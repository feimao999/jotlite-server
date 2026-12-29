//! Server-side SQLite (WAL) metadata + change log and filesystem blob storage.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Mutex;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use jot_model::{
    now_ms, ChangeKind, DeltaChange, DeltaResponse, Folder, ItemEnvelope, ItemType, JotId, Note,
    Resource, ShareInfo, SyncInfo,
};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::config::{Config, OidcConfig};

const SERVER_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id      TEXT PRIMARY KEY,
    email   TEXT UNIQUE NOT NULL,
    pw_hash TEXT NOT NULL,
    created INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token   TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    expires INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS items (
    user_id   TEXT NOT NULL,
    id        TEXT NOT NULL,
    type      INTEGER NOT NULL,
    rev       INTEGER NOT NULL,
    size      INTEGER NOT NULL,
    blob_path TEXT NOT NULL,
    updated   INTEGER NOT NULL,
    deleted   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(user_id, id)
);

CREATE TABLE IF NOT EXISTS changes (
    seq     INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    type    INTEGER NOT NULL,
    change  INTEGER NOT NULL,
    rev     INTEGER NOT NULL,
    updated INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS changes_user_seq ON changes(user_id, seq);

CREATE TABLE IF NOT EXISTS user_info (
    user_id   TEXT PRIMARY KEY,
    info_json TEXT NOT NULL,
    updated   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS blobs (
    user_id   TEXT NOT NULL,
    id        TEXT NOT NULL,
    size      INTEGER NOT NULL,
    sha256    TEXT NOT NULL,
    blob_path TEXT NOT NULL,
    updated   INTEGER NOT NULL,
    PRIMARY KEY(user_id, id)
);

CREATE TABLE IF NOT EXISTS oidc_identities (
    issuer  TEXT NOT NULL,
    sub     TEXT NOT NULL,
    user_id TEXT NOT NULL,
    created INTEGER NOT NULL,
    PRIMARY KEY(issuer, sub)
);

CREATE INDEX IF NOT EXISTS idx_oidc_user ON oidc_identities(user_id);

CREATE TABLE IF NOT EXISTS shares (
    share_id      TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL,
    note_id       TEXT NOT NULL,
    title         TEXT NOT NULL,
    body_md       TEXT NOT NULL,
    rendered_html TEXT NOT NULL,
    has_math      INTEGER NOT NULL DEFAULT 0,
    has_mermaid   INTEGER NOT NULL DEFAULT 0,
    created       INTEGER NOT NULL,
    updated       INTEGER NOT NULL,
    expires_at    INTEGER
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_shares_user_note ON shares(user_id, note_id);

CREATE TABLE IF NOT EXISTS share_resources (
    share_id    TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    filename    TEXT NOT NULL,
    mime        TEXT NOT NULL,
    blob_path   TEXT NOT NULL,
    PRIMARY KEY(share_id, resource_id)
);

CREATE TABLE IF NOT EXISTS server_settings (
    key     TEXT PRIMARY KEY,
    value   TEXT NOT NULL,
    updated INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS server_tasks (
    task_key       TEXT PRIMARY KEY,
    enabled        INTEGER NOT NULL DEFAULT 1,
    interval_hours INTEGER NOT NULL DEFAULT 24,
    last_run_at    INTEGER,
    last_status    TEXT NOT NULL DEFAULT '',
    last_summary   TEXT NOT NULL DEFAULT ''
);
"#;

#[derive(Debug, Error)]
pub enum ServerDbError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("model error: {0}")]
    Model(#[from] jot_model::ModelError),
    #[error("user already exists: {0}")]
    UserExists(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("unauthorized")]
    Unauthorized,
    #[error("account is disabled")]
    Disabled,
    #[error("storage quota exceeded ({used} / {limit} bytes)")]
    QuotaExceeded { used: i64, limit: i64 },
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("conflict: current_rev={current_rev}, deleted={deleted}")]
    Conflict { current_rev: i64, deleted: bool },
    #[error("internal error: {0}")]
    Internal(String),
}

pub type DbResult<T> = Result<T, ServerDbError>;

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: String,
    pub email: String,
    pub created: i64,
    pub is_admin: bool,
    pub is_disabled: bool,
    pub quota_bytes: i64,
    pub is_oidc: bool,
    pub has_local_password: bool,
}

impl UserRecord {
    /// Returns true if this account is the Compose-managed break-glass local administrator.
    /// Such accounts can only be enabled, disabled, or password-changed via `docker-compose.yml`.
    pub fn is_compose_managed_local_admin(&self) -> bool {
        self.is_admin && !self.is_oidc && self.has_local_password
    }
}

fn default_rt_oidc_display_name() -> String {
    "Authentik SSO".to_string()
}

fn default_rt_oidc_scopes() -> String {
    "openid email profile".to_string()
}

fn default_rt_oidc_auto_provision() -> bool {
    true
}

/// Persistent runtime settings stored in SQLite (`server_settings`) and hot-reloaded in memory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeServerSettings {
    #[serde(default)]
    pub oidc_enabled: bool,
    #[serde(default)]
    pub oidc_issuer: String,
    #[serde(default)]
    pub oidc_client_id: String,
    #[serde(default)]
    pub oidc_client_secret: Option<String>,
    #[serde(default)]
    pub oidc_public_base_url: String,
    #[serde(default = "default_rt_oidc_display_name")]
    pub oidc_display_name: String,
    #[serde(default = "default_rt_oidc_scopes")]
    pub oidc_scopes: String,
    #[serde(default = "default_rt_oidc_auto_provision")]
    pub oidc_auto_provision: bool,
    #[serde(default)]
    pub default_quota_mb: u64,
}

impl Default for RuntimeServerSettings {
    fn default() -> Self {
        Self {
            oidc_enabled: false,
            oidc_issuer: String::new(),
            oidc_client_id: String::new(),
            oidc_client_secret: None,
            oidc_public_base_url: String::new(),
            oidc_display_name: default_rt_oidc_display_name(),
            oidc_scopes: default_rt_oidc_scopes(),
            oidc_auto_provision: default_rt_oidc_auto_provision(),
            default_quota_mb: 0,
        }
    }
}

impl RuntimeServerSettings {
    pub fn from_config(cfg: &Config) -> Self {
        let mut s = Self {
            default_quota_mb: cfg.default_quota_mb,
            ..Self::default()
        };
        if let Some(o) = &cfg.oidc {
            s.oidc_enabled = o.is_enabled();
            s.oidc_issuer = o.issuer.clone();
            s.oidc_client_id = o.client_id.clone();
            s.oidc_client_secret = o.client_secret.clone();
            s.oidc_public_base_url = o.public_base_url.clone();
            if !o.display_name.trim().is_empty() {
                s.oidc_display_name = o.display_name.clone();
            }
            if !o.scopes.trim().is_empty() {
                s.oidc_scopes = o.scopes.clone();
            }
            s.oidc_auto_provision = o.auto_provision;
        }
        s
    }

    pub fn to_oidc_config(&self) -> Option<OidcConfig> {
        if !self.oidc_enabled {
            return None;
        }
        let cfg = OidcConfig {
            issuer: self.oidc_issuer.trim().to_string(),
            client_id: self.oidc_client_id.trim().to_string(),
            client_secret: self
                .oidc_client_secret
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string),
            public_base_url: self
                .oidc_public_base_url
                .trim()
                .trim_end_matches('/')
                .to_string(),
            display_name: if self.oidc_display_name.trim().is_empty() {
                default_rt_oidc_display_name()
            } else {
                self.oidc_display_name.trim().to_string()
            },
            scopes: if self.oidc_scopes.trim().is_empty() {
                default_rt_oidc_scopes()
            } else {
                self.oidc_scopes.trim().to_string()
            },
            auto_provision: self.oidc_auto_provision,
        };
        if cfg.is_enabled() {
            Some(cfg)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct TaskScheduleRow {
    pub task_key: String,
    pub enabled: bool,
    pub interval_hours: i64,
    pub last_run_at: Option<i64>,
    pub last_status: String,
    pub last_summary: String,
}

#[derive(Debug, Clone)]
pub struct UserSummaryRow {
    pub user: UserRecord,
    pub item_count: i64,
    pub blob_count: i64,
    pub used_bytes: i64,
    pub active_sessions: i64,
    pub last_sync_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct UserStats {
    pub notes: i64,
    pub folders: i64,
    pub tags: i64,
    pub resources: i64,
    pub total_items: i64,
    pub blob_count: i64,
    pub used_bytes: i64,
    pub quota_bytes: i64,
    pub share_count: i64,
    pub active_sessions: i64,
    pub last_sync_at: Option<i64>,
    pub e2ee_enabled: bool,
}

#[derive(Debug, Clone)]
pub struct ServerStats {
    pub total_users: i64,
    pub admin_users: i64,
    pub disabled_users: i64,
    pub oidc_users: i64,
    pub active_sessions: i64,
    pub total_items: i64,
    pub total_blobs: i64,
    pub total_shares: i64,
    pub items_bytes: i64,
    pub blobs_bytes: i64,
    pub db_file_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct SessionInfoRow {
    pub token_prefix: String,
    pub kind: String,
    pub label: String,
    pub created: i64,
    pub last_used: i64,
    pub expires: i64,
    pub is_current: bool,
}

#[derive(Debug, Clone)]
pub struct AdminItemRow {
    pub user_id: String,
    pub user_email: String,
    pub id: String,
    pub item_type: u8,
    pub rev: i64,
    pub size: i64,
    pub updated: i64,
    pub deleted: bool,
}

#[derive(Debug, Clone)]
pub struct ItemsPage {
    pub rows: Vec<AdminItemRow>,
    pub total: i64,
    pub page: usize,
    pub per_page: usize,
}

#[derive(Debug, Clone)]
pub struct ReadOnlyFolder {
    pub id: String,
    pub parent_id: Option<String>,
    pub title: String,
    pub note_count: usize,
}

#[derive(Debug, Clone)]
pub struct ReadOnlyNoteSummary {
    pub id: String,
    pub folder_id: String,
    pub title: String,
    pub is_todo: bool,
    pub todo_completed: bool,
    pub updated_time: i64,
}

#[derive(Debug, Clone)]
pub struct ReadOnlyNoteDetail {
    pub id: String,
    pub folder_id: String,
    pub folder_title: String,
    pub title: String,
    pub body_md: String,
    pub is_todo: bool,
    pub todo_completed: bool,
    pub created_time: i64,
    pub updated_time: i64,
}

#[derive(Debug, Clone)]
pub struct ReadOnlyNotesView {
    pub encrypted: bool,
    pub folders: Vec<ReadOnlyFolder>,
    pub notes: Vec<ReadOnlyNoteSummary>,
    pub total_notes: usize,
}

#[derive(Debug, Clone)]
pub struct MaintenanceResult {
    pub label: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct StoredItem {
    pub id: JotId,
    pub item_type: ItemType,
    pub rev: i64,
    pub updated: i64,
    pub envelope: ItemEnvelope,
}

#[derive(Debug, Clone)]
pub struct PutOutcome {
    pub id: JotId,
    pub rev: i64,
    pub updated: i64,
}

#[derive(Debug, Clone)]
pub struct DeleteOutcome {
    pub id: JotId,
    pub rev: i64,
}

#[derive(Debug, Clone)]
pub struct PublicShareRecord {
    pub share_id: String,
    pub note_id: JotId,
    pub title: String,
    pub rendered_html: String,
    pub has_math: bool,
    pub has_mermaid: bool,
    pub created: i64,
    pub updated: i64,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct ShareResourceData {
    pub id: JotId,
    pub filename: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

pub struct ServerStore {
    conn: Mutex<Connection>,
    db_path: PathBuf,
    blobs_dir: PathBuf,
    session_ttl_ms: i64,
}

impl ServerStore {
    pub fn open(db_path: &Path, blobs_dir: &Path, session_ttl_days: u64) -> DbResult<Self> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::create_dir_all(blobs_dir)?;

        let conn = Connection::open(db_path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.execute_batch(SERVER_SCHEMA_SQL)?;
        migrate_server_schema(&conn)?;

        let ttl_ms = (session_ttl_days.max(1) as i64).saturating_mul(86_400_000);
        Ok(Self {
            conn: Mutex::new(conn),
            db_path: db_path.to_path_buf(),
            blobs_dir: blobs_dir.to_path_buf(),
            session_ttl_ms: ttl_ms,
        })
    }

    fn lock(&self) -> DbResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| ServerDbError::Internal("server db mutex poisoned".to_string()))
    }

    // ------------------------------------------------------------------------
    // Users & Sessions
    // ------------------------------------------------------------------------

    pub fn create_user(&self, email: &str, password: &str) -> DbResult<UserRecord> {
        self.create_user_with_options(email, password, false, 0)
    }

    pub fn create_user_with_options(
        &self,
        email: &str,
        password: &str,
        is_admin: bool,
        quota_bytes: i64,
    ) -> DbResult<UserRecord> {
        let email_norm = email.trim().to_lowercase();
        let salt = SaltString::generate(&mut OsRng);
        let pw_hash = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| ServerDbError::Internal(format!("password hashing failed: {e}")))?
            .to_string();

        let id = Uuid::new_v4().simple().to_string();
        let now = now_ms();
        let conn = self.lock()?;

        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM users WHERE email = ?1)",
            [&email_norm],
            |r| r.get(0),
        )?;
        if exists {
            return Err(ServerDbError::UserExists(email_norm));
        }

        conn.execute(
            "INSERT INTO users(id, email, pw_hash, created, is_admin, is_disabled, quota_bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            params![
                id,
                email_norm,
                pw_hash,
                now,
                i64::from(is_admin),
                quota_bytes.max(0)
            ],
        )?;

        Ok(UserRecord {
            id,
            email: email_norm,
            created: now,
            is_admin,
            is_disabled: false,
            quota_bytes: quota_bytes.max(0),
            is_oidc: false,
            has_local_password: true,
        })
    }

    /// Idempotent startup sync for the single Compose-managed local administrator account.
    /// - Controlled exclusively by `JOT_ADMIN_EMAIL`, `JOT_ADMIN_PASSWORD`, and `JOT_ADMIN_ENABLED`.
    /// - Creates the local admin on first boot; updates password and enabled/disabled state on every boot.
    /// - When `enabled == false`, immediately revokes all existing sessions for that local admin.
    pub fn sync_managed_local_admin(
        &self,
        email: &str,
        password: &str,
        enabled: bool,
    ) -> DbResult<bool> {
        let email_norm = email.trim().to_lowercase();
        if email_norm.is_empty() || password.is_empty() {
            return Ok(false);
        }
        let existing: Option<(String, String, i64, i64)> = {
            let conn = self.lock()?;
            conn.query_row(
                "SELECT id, pw_hash, is_admin, is_disabled FROM users WHERE email = ?1",
                [&email_norm],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
        };
        let Some((user_id, pw_hash, is_admin, is_disabled)) = existing else {
            let created = self.create_user_with_options(&email_norm, password, true, 0)?;
            if !enabled {
                let conn = self.lock()?;
                conn.execute(
                    "UPDATE users SET is_disabled = 1 WHERE id = ?1",
                    [&created.id],
                )?;
            }
            return Ok(true);
        };
        if pw_hash == "!oidc-only" {
            return Ok(false);
        }

        let want_disabled = i64::from(!enabled);
        if is_admin == 0 || is_disabled != want_disabled {
            let conn = self.lock()?;
            conn.execute(
                "UPDATE users SET is_admin = 1, is_disabled = ?1 WHERE id = ?2",
                params![want_disabled, &user_id],
            )?;
            if !enabled {
                conn.execute("DELETE FROM sessions WHERE user_id = ?1", [&user_id])?;
            }
        }

        let matches = PasswordHash::new(&pw_hash)
            .ok()
            .and_then(|parsed| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &parsed)
                    .ok()
            })
            .is_some();
        if !matches {
            self.update_user_password(&email_norm, password)?;
        }
        Ok(false)
    }

    /// Backwards-compatible wrapper that bootstraps an enabled local administrator account.
    pub fn ensure_admin_user(&self, email: &str, password: &str) -> DbResult<bool> {
        self.sync_managed_local_admin(email, password, true)
    }

    pub fn set_user_admin_by_email(&self, email: &str, is_admin: bool) -> DbResult<()> {
        let email_norm = email.trim().to_lowercase();
        let conn = self.lock()?;
        let affected = conn.execute(
            "UPDATE users SET is_admin = ?1 WHERE email = ?2",
            params![i64::from(is_admin), email_norm],
        )?;
        if affected == 0 {
            return Err(ServerDbError::NotFound(format!("user {email_norm}")));
        }
        Ok(())
    }

    pub fn update_user_password(&self, email: &str, new_password: &str) -> DbResult<()> {
        let email_norm = email.trim().to_lowercase();
        let salt = SaltString::generate(&mut OsRng);
        let pw_hash = Argon2::default()
            .hash_password(new_password.as_bytes(), &salt)
            .map_err(|e| ServerDbError::Internal(format!("password hashing failed: {e}")))?
            .to_string();

        let conn = self.lock()?;
        let affected = conn.execute(
            "UPDATE users SET pw_hash = ?1 WHERE email = ?2",
            params![pw_hash, email_norm],
        )?;
        if affected == 0 {
            return Err(ServerDbError::NotFound(format!("user {email_norm}")));
        }
        Ok(())
    }

    pub fn change_password_verified(
        &self,
        user_id: &str,
        current_password: &str,
        new_password: &str,
    ) -> DbResult<()> {
        if new_password.len() < 6 {
            return Err(ServerDbError::BadRequest(
                "新密码长度至少为 6 位".to_string(),
            ));
        }
        let conn = self.lock()?;
        let row: Option<(String, i64, i64)> = conn
            .query_row(
                "SELECT u.pw_hash, u.is_admin,
                        EXISTS(SELECT 1 FROM oidc_identities oi WHERE oi.user_id = u.id) AS is_oidc
                 FROM users u WHERE u.id = ?1",
                [user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((pw_hash, is_admin, is_oidc)) = row else {
            return Err(ServerDbError::NotFound("user".to_string()));
        };
        if pw_hash == "!oidc-only" {
            return Err(ServerDbError::BadRequest(
                "OIDC 账号请前往 Authentik 修改密码".to_string(),
            ));
        }
        if is_admin != 0 && is_oidc == 0 {
            return Err(ServerDbError::BadRequest(
                "本地兜底管理员密码由 docker-compose.yml（JOT_ADMIN_PASSWORD）独占管理，无法在网页端修改"
                    .to_string(),
            ));
        }
        let parsed = PasswordHash::new(&pw_hash).map_err(|_| ServerDbError::Unauthorized)?;
        Argon2::default()
            .verify_password(current_password.as_bytes(), &parsed)
            .map_err(|_| ServerDbError::BadRequest("当前密码不正确".to_string()))?;

        let salt = SaltString::generate(&mut OsRng);
        let next_hash = Argon2::default()
            .hash_password(new_password.as_bytes(), &salt)
            .map_err(|e| ServerDbError::Internal(format!("password hashing failed: {e}")))?
            .to_string();
        conn.execute(
            "UPDATE users SET pw_hash = ?1 WHERE id = ?2",
            params![next_hash, user_id],
        )?;
        Ok(())
    }

    pub fn list_users(&self) -> DbResult<Vec<UserRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT u.id, u.email, u.created, u.is_admin, u.is_disabled, u.quota_bytes, u.pw_hash,
                    EXISTS(SELECT 1 FROM oidc_identities oi WHERE oi.user_id = u.id) AS is_oidc
             FROM users u
             ORDER BY u.created ASC",
        )?;
        let rows = stmt
            .query_map([], map_user_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn list_users_detailed(&self, query: Option<&str>) -> DbResult<Vec<UserSummaryRow>> {
        let conn = self.lock()?;
        let now = now_ms();
        let q = query
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
        let mut stmt = conn.prepare(
            "SELECT u.id, u.email, u.created, u.is_admin, u.is_disabled, u.quota_bytes, u.pw_hash,
                    EXISTS(SELECT 1 FROM oidc_identities oi WHERE oi.user_id = u.id) AS is_oidc,
                    (SELECT COUNT(*) FROM items i WHERE i.user_id = u.id AND i.deleted = 0) AS item_cnt,
                    (SELECT COUNT(*) FROM blobs b WHERE b.user_id = u.id) AS blob_cnt,
                    (SELECT COALESCE(SUM(i.size), 0) FROM items i WHERE i.user_id = u.id AND i.deleted = 0)
                      + (SELECT COALESCE(SUM(b.size), 0) FROM blobs b WHERE b.user_id = u.id) AS used_bytes,
                    (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.expires > ?1) AS sess_cnt,
                    (SELECT MAX(i.updated) FROM items i WHERE i.user_id = u.id) AS last_sync
             FROM users u
             ORDER BY u.is_admin DESC, u.created ASC",
        )?;
        let all = stmt
            .query_map([now], |r| {
                let user = map_user_row(r)?;
                Ok(UserSummaryRow {
                    user,
                    item_count: r.get(8)?,
                    blob_count: r.get(9)?,
                    used_bytes: r.get(10)?,
                    active_sessions: r.get(11)?,
                    last_sync_at: r.get(12)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(match q {
            Some(needle) => all
                .into_iter()
                .filter(|row| row.user.email.contains(&needle) || row.user.id.contains(&needle))
                .collect(),
            None => all,
        })
    }

    pub fn admin_update_user(
        &self,
        actor_user_id: &str,
        target_user_id: &str,
        is_admin: bool,
        is_disabled: bool,
        quota_bytes: i64,
    ) -> DbResult<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

        let target: Option<(i64, i64, String, i64)> = tx
            .query_row(
                "SELECT u.is_admin, u.is_disabled, u.pw_hash,
                        EXISTS(SELECT 1 FROM oidc_identities oi WHERE oi.user_id = u.id) AS is_oidc
                 FROM users u WHERE u.id = ?1",
                [target_user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((was_admin, was_disabled, pw_hash, is_oidc)) = target else {
            return Err(ServerDbError::NotFound("user".to_string()));
        };

        if was_admin != 0 && is_oidc == 0 && pw_hash != "!oidc-only" {
            return Err(ServerDbError::BadRequest(
                "本地兜底管理员由 docker-compose.yml（JOT_ADMIN_ENABLED / JOT_ADMIN_PASSWORD）独占管理，任何网页管理员均无法修改"
                    .to_string(),
            ));
        }

        if actor_user_id == target_user_id {
            if is_disabled {
                return Err(ServerDbError::BadRequest(
                    "不能禁用当前正在登录的管理员账号（请先用另一个管理员账号登录后操作）"
                        .to_string(),
                ));
            }
            if !is_admin {
                return Err(ServerDbError::BadRequest(
                    "不能取消当前登录账号的管理员权限".to_string(),
                ));
            }
        }

        let was_active_admin = was_admin != 0 && was_disabled == 0;
        let will_be_active_admin = is_admin && !is_disabled;
        if was_active_admin && !will_be_active_admin {
            let other_active_admins: i64 = tx.query_row(
                "SELECT COUNT(*) FROM users WHERE is_admin = 1 AND is_disabled = 0 AND id != ?1",
                [target_user_id],
                |r| r.get(0),
            )?;
            if other_active_admins == 0 {
                return Err(ServerDbError::BadRequest(
                    "至少需要保留 1 个启用的管理员账号（请先将另一个 Authentik 账号设为管理员，再禁用本地管理员）"
                        .to_string(),
                ));
            }
        }

        tx.execute(
            "UPDATE users SET is_admin = ?1, is_disabled = ?2, quota_bytes = ?3 WHERE id = ?4",
            params![
                i64::from(is_admin),
                i64::from(is_disabled),
                quota_bytes.max(0),
                target_user_id
            ],
        )?;

        if is_disabled {
            tx.execute("DELETE FROM sessions WHERE user_id = ?1", [target_user_id])?;
        }

        tx.commit()?;
        Ok(())
    }

    pub fn admin_reset_local_password(
        &self,
        target_user_id: &str,
        new_password: &str,
    ) -> DbResult<()> {
        if new_password.len() < 6 {
            return Err(ServerDbError::BadRequest(
                "新密码长度至少为 6 位".to_string(),
            ));
        }
        let conn = self.lock()?;
        let row: Option<(String, i64, i64)> = conn
            .query_row(
                "SELECT u.pw_hash, u.is_admin,
                        EXISTS(SELECT 1 FROM oidc_identities oi WHERE oi.user_id = u.id) AS is_oidc
                 FROM users u WHERE u.id = ?1",
                [target_user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((pw_hash, is_admin, is_oidc)) = row else {
            return Err(ServerDbError::NotFound("user".to_string()));
        };
        if pw_hash == "!oidc-only" {
            return Err(ServerDbError::BadRequest(
                "该账号由 Authentik/OIDC 管理，无法设置本地密码".to_string(),
            ));
        }
        if is_admin != 0 && is_oidc == 0 {
            return Err(ServerDbError::BadRequest(
                "本地兜底管理员密码由 docker-compose.yml（JOT_ADMIN_PASSWORD）独占管理，无法在网页端重置"
                    .to_string(),
            ));
        }
        let salt = SaltString::generate(&mut OsRng);
        let next_hash = Argon2::default()
            .hash_password(new_password.as_bytes(), &salt)
            .map_err(|e| ServerDbError::Internal(format!("password hashing failed: {e}")))?
            .to_string();
        conn.execute(
            "UPDATE users SET pw_hash = ?1 WHERE id = ?2",
            params![next_hash, target_user_id],
        )?;
        Ok(())
    }

    pub fn admin_delete_user(&self, actor_user_id: &str, target_user_id: &str) -> DbResult<()> {
        if actor_user_id == target_user_id {
            return Err(ServerDbError::BadRequest(
                "不能删除当前正在登录的管理员账号".to_string(),
            ));
        }
        let email: Option<String> = {
            let conn = self.lock()?;
            let row: Option<(String, i64, i64, String, i64)> = conn
                .query_row(
                    "SELECT u.email, u.is_admin, u.is_disabled, u.pw_hash,
                            EXISTS(SELECT 1 FROM oidc_identities oi WHERE oi.user_id = u.id) AS is_oidc
                     FROM users u WHERE u.id = ?1",
                    [target_user_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            if let Some((email, is_admin, is_disabled, pw_hash, is_oidc)) = row {
                if is_admin != 0 && is_oidc == 0 && pw_hash != "!oidc-only" {
                    return Err(ServerDbError::BadRequest(
                        "本地兜底管理员由 docker-compose.yml 独占管理，无法在网页端删除"
                            .to_string(),
                    ));
                }
                if is_admin != 0 && is_disabled == 0 {
                    let other_active_admins: i64 = conn.query_row(
                        "SELECT COUNT(*) FROM users WHERE is_admin = 1 AND is_disabled = 0 AND id != ?1",
                        [target_user_id],
                        |r| r.get(0),
                    )?;
                    if other_active_admins == 0 {
                        return Err(ServerDbError::BadRequest(
                            "不能删除最后一个启用的管理员账号".to_string(),
                        ));
                    }
                }
                Some(email)
            } else {
                None
            }
        };
        let Some(email) = email else {
            return Err(ServerDbError::NotFound("user".to_string()));
        };
        self.delete_user(&email)
    }

    pub fn delete_user(&self, email: &str) -> DbResult<()> {
        let email_norm = email.trim().to_lowercase();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let user_id: Option<String> = tx
            .query_row(
                "SELECT id FROM users WHERE email = ?1",
                [&email_norm],
                |r| r.get(0),
            )
            .optional()?;
        let Some(uid) = user_id else {
            return Err(ServerDbError::NotFound(format!("user {email_norm}")));
        };
        tx.execute("DELETE FROM sessions WHERE user_id = ?1", [&uid])?;
        tx.execute("DELETE FROM oidc_identities WHERE user_id = ?1", [&uid])?;
        tx.execute(
            "DELETE FROM share_resources WHERE share_id IN (SELECT share_id FROM shares WHERE user_id = ?1)",
            [&uid],
        )?;
        tx.execute("DELETE FROM shares WHERE user_id = ?1", [&uid])?;
        tx.execute("DELETE FROM items WHERE user_id = ?1", [&uid])?;
        tx.execute("DELETE FROM changes WHERE user_id = ?1", [&uid])?;
        tx.execute("DELETE FROM user_info WHERE user_id = ?1", [&uid])?;
        tx.execute("DELETE FROM blobs WHERE user_id = ?1", [&uid])?;
        tx.execute("DELETE FROM users WHERE id = ?1", [&uid])?;
        tx.commit()?;

        let user_blob_dir = self.blobs_dir.join(&uid);
        if user_blob_dir.exists() {
            let _ = std::fs::remove_dir_all(user_blob_dir);
        }
        Ok(())
    }

    pub fn authenticate(&self, email: &str, password: &str) -> DbResult<(UserRecord, String, i64)> {
        let (user, token, _csrf, expires) =
            self.authenticate_with_meta(email, password, "api", "")?;
        Ok((user, token, expires))
    }

    pub fn authenticate_with_meta(
        &self,
        email: &str,
        password: &str,
        kind: &str,
        label: &str,
    ) -> DbResult<(UserRecord, String, String, i64)> {
        let email_norm = email.trim().to_lowercase();
        let conn = self.lock()?;
        let row: Option<(UserRecord, String)> = conn
            .query_row(
                "SELECT u.id, u.email, u.created, u.is_admin, u.is_disabled, u.quota_bytes, u.pw_hash,
                        EXISTS(SELECT 1 FROM oidc_identities oi WHERE oi.user_id = u.id) AS is_oidc
                 FROM users u WHERE u.email = ?1",
                [&email_norm],
                |r| {
                    let user = map_user_row(r)?;
                    let pw_hash: String = r.get(6)?;
                    Ok((user, pw_hash))
                },
            )
            .optional()?;

        let Some((user, pw_hash)) = row else {
            return Err(ServerDbError::Unauthorized);
        };
        if user.is_disabled {
            return Err(ServerDbError::Disabled);
        }

        let parsed_hash = PasswordHash::new(&pw_hash).map_err(|_| ServerDbError::Unauthorized)?;
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed_hash)
            .map_err(|_| ServerDbError::Unauthorized)?;

        let (token, csrf, expires) =
            insert_session_row(&conn, &user.id, self.session_ttl_ms, kind, label)?;

        Ok((user, token, csrf, expires))
    }

    pub fn verify_session(&self, token: &str) -> DbResult<UserRecord> {
        let (user, _csrf, _kind) = self.verify_session_full(token)?;
        Ok(user)
    }

    pub fn verify_session_full(&self, token: &str) -> DbResult<(UserRecord, String, String)> {
        let conn = self.lock()?;
        let now = now_ms();
        let row: Option<(UserRecord, i64, String, String)> = conn
            .query_row(
                "SELECT u.id, u.email, u.created, u.is_admin, u.is_disabled, u.quota_bytes, u.pw_hash,
                        EXISTS(SELECT 1 FROM oidc_identities oi WHERE oi.user_id = u.id) AS is_oidc,
                        s.expires, s.csrf_token, s.kind
                 FROM sessions s
                 JOIN users u ON u.id = s.user_id
                 WHERE s.token = ?1",
                [token],
                |r| {
                    let user = map_user_row(r)?;
                    Ok((user, r.get(8)?, r.get(9)?, r.get(10)?))
                },
            )
            .optional()?;

        let Some((user, expires, csrf_token, kind)) = row else {
            return Err(ServerDbError::Unauthorized);
        };

        if user.is_disabled || expires <= now {
            let _ = conn.execute("DELETE FROM sessions WHERE token = ?1", [token]);
            return Err(ServerDbError::Unauthorized);
        }

        // Slide expiration forward when past halfway point & track last_used.
        let half_ttl = self.session_ttl_ms / 2;
        if expires - now < half_ttl {
            let new_exp = now.saturating_add(self.session_ttl_ms);
            let _ = conn.execute(
                "UPDATE sessions SET expires = ?1, last_used = ?2 WHERE token = ?3",
                params![new_exp, now, token],
            );
        } else {
            let _ = conn.execute(
                "UPDATE sessions SET last_used = ?1 WHERE token = ?2",
                params![now, token],
            );
        }

        Ok((user, csrf_token, kind))
    }

    pub fn revoke_session(&self, token: &str) -> DbResult<()> {
        let conn = self.lock()?;
        conn.execute("DELETE FROM sessions WHERE token = ?1", [token])?;
        Ok(())
    }

    pub fn list_user_sessions(
        &self,
        user_id: &str,
        current_token: &str,
    ) -> DbResult<Vec<SessionInfoRow>> {
        let conn = self.lock()?;
        let now = now_ms();
        let mut stmt = conn.prepare(
            "SELECT token, kind, label, created, last_used, expires
             FROM sessions
             WHERE user_id = ?1 AND expires > ?2
             ORDER BY last_used DESC, created DESC",
        )?;
        let rows = stmt
            .query_map(params![user_id, now], |r| {
                let tok: String = r.get(0)?;
                let prefix = tok.chars().take(12).collect::<String>();
                Ok(SessionInfoRow {
                    token_prefix: prefix,
                    kind: r.get(1)?,
                    label: r.get(2)?,
                    created: r.get(3)?,
                    last_used: r.get(4)?,
                    expires: r.get(5)?,
                    is_current: tok == current_token,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn revoke_user_session_by_prefix(&self, user_id: &str, prefix: &str) -> DbResult<usize> {
        let clean: String = prefix
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .take(16)
            .collect();
        if clean.len() < 8 {
            return Ok(0);
        }
        let pattern = format!("{clean}%");
        let conn = self.lock()?;
        let count = conn.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND token LIKE ?2",
            params![user_id, pattern],
        )?;
        Ok(count)
    }

    pub fn revoke_other_sessions(&self, user_id: &str, keep_token: &str) -> DbResult<usize> {
        let conn = self.lock()?;
        let count = conn.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND token != ?2",
            params![user_id, keep_token],
        )?;
        Ok(count)
    }

    /// Authenticates or auto-provisions a user coming from an OIDC provider (e.g. Authentik),
    /// binding `(issuer, sub)` to the local user account and issuing a regular session token.
    pub fn authenticate_oidc(
        &self,
        issuer: &str,
        sub: &str,
        email: &str,
        auto_provision: bool,
    ) -> DbResult<(UserRecord, String, i64)> {
        let (user, token, _csrf, expires) = self.authenticate_oidc_with_meta(
            issuer,
            sub,
            email,
            auto_provision,
            0,
            false,
            "api",
            "OIDC Client",
        )?;
        Ok((user, token, expires))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn authenticate_oidc_with_meta(
        &self,
        issuer: &str,
        sub: &str,
        email: &str,
        auto_provision: bool,
        default_quota_bytes: i64,
        auto_admin: bool,
        kind: &str,
        label: &str,
    ) -> DbResult<(UserRecord, String, String, i64)> {
        let email_norm = email.trim().to_lowercase();
        let now = now_ms();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

        // 1. Existing OIDC identity mapping
        let mapped_user: Option<UserRecord> = tx
            .query_row(
                "SELECT u.id, u.email, u.created, u.is_admin, u.is_disabled, u.quota_bytes, u.pw_hash, 1 AS is_oidc
                 FROM oidc_identities oi
                 JOIN users u ON u.id = oi.user_id
                 WHERE oi.issuer = ?1 AND oi.sub = ?2",
                params![issuer, sub],
                map_user_row,
            )
            .optional()?;

        let mut user = if let Some(u) = mapped_user {
            u
        } else {
            // 2. Match existing user by email, or auto-provision if enabled.
            let by_email: Option<UserRecord> = tx
                .query_row(
                    "SELECT u.id, u.email, u.created, u.is_admin, u.is_disabled, u.quota_bytes, u.pw_hash,
                            EXISTS(SELECT 1 FROM oidc_identities oi WHERE oi.user_id = u.id) AS is_oidc
                     FROM users u WHERE u.email = ?1",
                    [&email_norm],
                    map_user_row,
                )
                .optional()?;

            let mut user = if let Some(u) = by_email {
                u
            } else if auto_provision {
                let id = Uuid::new_v4().simple().to_string();
                let q = default_quota_bytes.max(0);
                // Non-PHC placeholder ensures password login fails for OIDC-managed accounts.
                tx.execute(
                    "INSERT INTO users(id, email, pw_hash, created, is_admin, is_disabled, quota_bytes)
                     VALUES (?1, ?2, '!oidc-only', ?3, ?4, 0, ?5)",
                    params![id, email_norm, now, i64::from(auto_admin), q],
                )?;
                UserRecord {
                    id,
                    email: email_norm,
                    created: now,
                    is_admin: auto_admin,
                    is_disabled: false,
                    quota_bytes: q,
                    is_oidc: true,
                    has_local_password: false,
                }
            } else {
                return Err(ServerDbError::Unauthorized);
            };

            tx.execute(
                "INSERT OR REPLACE INTO oidc_identities(issuer, sub, user_id, created)
                 VALUES (?1, ?2, ?3, ?4)",
                params![issuer, sub, user.id, now],
            )?;
            user.is_oidc = true;
            user
        };

        if user.is_disabled {
            return Err(ServerDbError::Disabled);
        }

        if auto_admin && !user.is_admin {
            tx.execute("UPDATE users SET is_admin = 1 WHERE id = ?1", [&user.id])?;
            user.is_admin = true;
        }

        let (token, csrf, expires) =
            insert_session_row(&tx, &user.id, self.session_ttl_ms, kind, label)?;
        tx.commit()?;

        Ok((user, token, csrf, expires))
    }

    // ------------------------------------------------------------------------
    // Public Note Shares (P5)
    // ------------------------------------------------------------------------

    /// Looks up the existing `share_id` for `(user_id, note_id)` if the note is already shared.
    pub fn find_share_id_for_note(
        &self,
        user_id: &str,
        note_id: JotId,
    ) -> DbResult<Option<String>> {
        let conn = self.lock()?;
        let found: Option<String> = conn
            .query_row(
                "SELECT share_id FROM shares WHERE user_id = ?1 AND note_id = ?2",
                params![user_id, note_id.to_hex()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_share(
        &self,
        user_id: &str,
        share_id: &str,
        note_id: JotId,
        title: &str,
        body_md: &str,
        rendered_html: &str,
        has_math: bool,
        has_mermaid: bool,
        expires_at: Option<i64>,
        resources: &[ShareResourceData],
    ) -> DbResult<ShareInfo> {
        let now = now_ms();
        let note_hex = note_id.to_hex();

        // Persist embedded resource snapshots on disk under `blobs_dir/shares/{share_id}/{res_id}`.
        let mut written_resources = Vec::with_capacity(resources.len());
        for res in resources {
            let res_hex = res.id.to_hex();
            let rel_path = PathBuf::from("shares").join(share_id).join(&res_hex);
            let full_path = self.blobs_dir.join(&rel_path);
            write_atomic(&full_path, &res.bytes)?;
            written_resources.push((
                res_hex,
                res.filename.clone(),
                res.mime.clone(),
                rel_path.to_string_lossy().to_string(),
            ));
        }

        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

        let existing_created: Option<i64> = tx
            .query_row(
                "SELECT created FROM shares WHERE share_id = ?1 AND user_id = ?2",
                params![share_id, user_id],
                |r| r.get(0),
            )
            .optional()?;
        let created = existing_created.unwrap_or(now);

        tx.execute(
            "INSERT INTO shares(share_id, user_id, note_id, title, body_md, rendered_html, has_math, has_mermaid, created, updated, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(share_id) DO UPDATE SET
                title = excluded.title,
                body_md = excluded.body_md,
                rendered_html = excluded.rendered_html,
                has_math = excluded.has_math,
                has_mermaid = excluded.has_mermaid,
                updated = excluded.updated,
                expires_at = excluded.expires_at",
            params![
                share_id,
                user_id,
                note_hex,
                title,
                body_md,
                rendered_html,
                if has_math { 1i64 } else { 0i64 },
                if has_mermaid { 1i64 } else { 0i64 },
                created,
                now,
                expires_at,
            ],
        )?;

        tx.execute(
            "DELETE FROM share_resources WHERE share_id = ?1",
            [share_id],
        )?;
        for (res_hex, filename, mime, rel_str) in written_resources {
            tx.execute(
                "INSERT INTO share_resources(share_id, resource_id, filename, mime, blob_path)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![share_id, res_hex, filename, mime, rel_str],
            )?;
        }

        tx.commit()?;

        Ok(ShareInfo {
            share_id: share_id.to_string(),
            note_id,
            title: title.to_string(),
            url_path: format!("/s/{share_id}"),
            created,
            updated: now,
            expires_at,
        })
    }

    pub fn list_shares(&self, user_id: &str, note_id: Option<JotId>) -> DbResult<Vec<ShareInfo>> {
        let conn = self.lock()?;
        let mut out = Vec::new();
        if let Some(nid) = note_id {
            let mut stmt = conn.prepare(
                "SELECT share_id, note_id, title, created, updated, expires_at
                 FROM shares WHERE user_id = ?1 AND note_id = ?2 ORDER BY updated DESC",
            )?;
            let rows = stmt.query_map(params![user_id, nid.to_hex()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                ))
            })?;
            for row in rows {
                let (share_id, note_hex, title, created, updated, expires_at) = row?;
                out.push(ShareInfo {
                    url_path: format!("/s/{share_id}"),
                    share_id,
                    note_id: JotId::from_str(&note_hex)?,
                    title,
                    created,
                    updated,
                    expires_at,
                });
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT share_id, note_id, title, created, updated, expires_at
                 FROM shares WHERE user_id = ?1 ORDER BY updated DESC",
            )?;
            let rows = stmt.query_map([user_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                ))
            })?;
            for row in rows {
                let (share_id, note_hex, title, created, updated, expires_at) = row?;
                out.push(ShareInfo {
                    url_path: format!("/s/{share_id}"),
                    share_id,
                    note_id: JotId::from_str(&note_hex)?,
                    title,
                    created,
                    updated,
                    expires_at,
                });
            }
        }
        Ok(out)
    }

    pub fn delete_share(&self, user_id: &str, share_id: &str) -> DbResult<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let affected = tx.execute(
            "DELETE FROM shares WHERE share_id = ?1 AND user_id = ?2",
            params![share_id, user_id],
        )?;
        if affected == 0 {
            return Err(ServerDbError::NotFound(format!("share {share_id}")));
        }
        tx.execute(
            "DELETE FROM share_resources WHERE share_id = ?1",
            [share_id],
        )?;
        tx.commit()?;

        let dir = self.blobs_dir.join("shares").join(share_id);
        if dir.exists() {
            let _ = std::fs::remove_dir_all(dir);
        }
        Ok(())
    }

    pub fn get_public_share(&self, share_id: &str) -> DbResult<PublicShareRecord> {
        struct ShareRow {
            note_hex: String,
            title: String,
            rendered_html: String,
            has_math: i64,
            has_mermaid: i64,
            created: i64,
            updated: i64,
            expires_at: Option<i64>,
        }

        let conn = self.lock()?;
        let row: Option<ShareRow> = conn
            .query_row(
                "SELECT note_id, title, rendered_html, has_math, has_mermaid, created, updated, expires_at
                 FROM shares WHERE share_id = ?1",
                [share_id],
                |r| {
                    Ok(ShareRow {
                        note_hex: r.get(0)?,
                        title: r.get(1)?,
                        rendered_html: r.get(2)?,
                        has_math: r.get(3)?,
                        has_mermaid: r.get(4)?,
                        created: r.get(5)?,
                        updated: r.get(6)?,
                        expires_at: r.get(7)?,
                    })
                },
            )
            .optional()?;

        let Some(r) = row else {
            return Err(ServerDbError::NotFound(format!("share {share_id}")));
        };

        if let Some(exp) = r.expires_at {
            if exp <= now_ms() {
                return Err(ServerDbError::NotFound(format!("share {share_id} expired")));
            }
        }

        Ok(PublicShareRecord {
            share_id: share_id.to_string(),
            note_id: JotId::from_str(&r.note_hex)?,
            title: r.title,
            rendered_html: r.rendered_html,
            has_math: r.has_math != 0,
            has_mermaid: r.has_mermaid != 0,
            created: r.created,
            updated: r.updated,
            expires_at: r.expires_at,
        })
    }

    pub fn get_public_share_resource(
        &self,
        share_id: &str,
        resource_id: JotId,
    ) -> DbResult<(String, String, Vec<u8>)> {
        // Ensure share still exists and is not expired.
        let _ = self.get_public_share(share_id)?;

        let row: Option<(String, String, String)> = {
            let conn = self.lock()?;
            conn.query_row(
                "SELECT filename, mime, blob_path
                 FROM share_resources WHERE share_id = ?1 AND resource_id = ?2",
                params![share_id, resource_id.to_hex()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
        };

        let Some((filename, mime, rel_path)) = row else {
            return Err(ServerDbError::NotFound(format!(
                "share resource {share_id}/{resource_id}"
            )));
        };
        let bytes = std::fs::read(self.blobs_dir.join(rel_path))?;
        Ok((filename, mime, bytes))
    }

    // ------------------------------------------------------------------------
    // Sync Info (/api/info)
    // ------------------------------------------------------------------------

    pub fn get_sync_info(&self, user_id: &str) -> DbResult<SyncInfo> {
        let conn = self.lock()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT info_json FROM user_info WHERE user_id = ?1",
                [user_id],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(serde_json::from_str(&s)?),
            None => Ok(SyncInfo::default()),
        }
    }

    pub fn put_sync_info(&self, user_id: &str, info: &SyncInfo) -> DbResult<SyncInfo> {
        let raw = serde_json::to_string(info)?;
        let now = now_ms();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO user_info(user_id, info_json, updated) VALUES (?1, ?2, ?3)
             ON CONFLICT(user_id) DO UPDATE SET info_json = excluded.info_json, updated = excluded.updated",
            params![user_id, raw, now],
        )?;
        Ok(info.clone())
    }

    // ------------------------------------------------------------------------
    // Items & Delta
    // ------------------------------------------------------------------------

    pub fn get_delta(&self, user_id: &str, cursor: i64, limit: usize) -> DbResult<DeltaResponse> {
        let clamped_limit = limit.clamp(1, 500) as i64;
        let fetch_limit = clamped_limit + 1;
        let conn = self.lock()?;

        let mut stmt = conn.prepare(
            "SELECT seq, item_id, type, change, rev, updated
             FROM changes
             WHERE user_id = ?1 AND seq > ?2
             ORDER BY seq ASC
             LIMIT ?3",
        )?;

        let rows: Vec<(i64, String, u8, u8, i64, i64)> = stmt
            .query_map(params![user_id, cursor, fetch_limit], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let has_more = rows.len() > clamped_limit as usize;
        let take_count = rows.len().min(clamped_limit as usize);

        let mut items = Vec::with_capacity(take_count);
        let mut next_cursor = cursor;
        for (seq, item_id_str, raw_type, raw_change, rev, updated) in
            rows.into_iter().take(take_count)
        {
            next_cursor = seq;
            items.push(DeltaChange {
                seq,
                id: JotId::from_str(&item_id_str)?,
                item_type: ItemType::try_from(raw_type)?,
                rev,
                change: ChangeKind::try_from(raw_change)?,
                updated,
            });
        }

        Ok(DeltaResponse {
            items,
            cursor: next_cursor,
            has_more,
        })
    }

    pub fn get_item(&self, user_id: &str, id: JotId) -> DbResult<StoredItem> {
        let (raw_type, rev, blob_path, updated, deleted) = {
            let conn = self.lock()?;
            let row: Option<(u8, i64, String, i64, i64)> = conn
                .query_row(
                    "SELECT type, rev, blob_path, updated, deleted
                     FROM items WHERE user_id = ?1 AND id = ?2",
                    params![user_id, id.to_hex()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            match row {
                Some(r) => r,
                None => return Err(ServerDbError::NotFound(format!("item {id}"))),
            }
        };

        if deleted != 0 {
            return Err(ServerDbError::NotFound(format!("item {id} deleted")));
        }

        let full_path = self.blobs_dir.join(blob_path);
        let bytes = std::fs::read(&full_path)?;
        let envelope: ItemEnvelope = serde_json::from_slice(&bytes)?;

        Ok(StoredItem {
            id,
            item_type: ItemType::try_from(raw_type)?,
            rev,
            updated,
            envelope,
        })
    }

    pub fn put_item(
        &self,
        user_id: &str,
        id: JotId,
        expected_rev: Option<i64>,
        envelope: &ItemEnvelope,
    ) -> DbResult<PutOutcome> {
        let payload = serde_json::to_vec(envelope)?;
        let item_type = envelope.item_type();
        let hex_id = id.to_hex();
        let rel_path = PathBuf::from(user_id)
            .join(&hex_id[..2])
            .join(format!("{hex_id}.json"));
        let full_path = self.blobs_dir.join(&rel_path);

        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

        let existing: Option<(i64, i64, i64)> = tx
            .query_row(
                "SELECT rev, deleted, size FROM items WHERE user_id = ?1 AND id = ?2",
                params![user_id, hex_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let (current_rev, was_deleted, prev_size, is_create) = match existing {
            Some((rev, del, sz)) => (rev, del != 0, if del != 0 { 0 } else { sz }, false),
            None => (0, false, 0, true),
        };

        if let Some(exp) = expected_rev {
            if exp != current_rev {
                return Err(ServerDbError::Conflict {
                    current_rev,
                    deleted: was_deleted,
                });
            }
        }

        let delta = (payload.len() as i64).saturating_sub(prev_size);
        if delta > 0 {
            check_user_quota(&tx, user_id, delta)?;
        }

        // Write blob atomically on disk before committing SQLite transaction.
        write_atomic(&full_path, &payload)?;

        let new_rev = current_rev + 1;
        let now = now_ms();
        let rel_str = rel_path.to_string_lossy().to_string();

        tx.execute(
            "INSERT INTO items(user_id, id, type, rev, size, blob_path, updated, deleted)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)
             ON CONFLICT(user_id, id) DO UPDATE SET
                type = excluded.type,
                rev = excluded.rev,
                size = excluded.size,
                blob_path = excluded.blob_path,
                updated = excluded.updated,
                deleted = 0",
            params![
                user_id,
                hex_id,
                item_type.as_u8(),
                new_rev,
                payload.len() as i64,
                rel_str,
                now,
            ],
        )?;

        let change_kind = if is_create || was_deleted {
            ChangeKind::Create
        } else {
            ChangeKind::Update
        };
        tx.execute(
            "INSERT INTO changes(user_id, item_id, type, change, rev, updated)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                user_id,
                hex_id,
                item_type.as_u8(),
                change_kind.as_u8(),
                new_rev,
                now,
            ],
        )?;

        tx.commit()?;
        Ok(PutOutcome {
            id,
            rev: new_rev,
            updated: now,
        })
    }

    pub fn delete_item(
        &self,
        user_id: &str,
        id: JotId,
        expected_rev: Option<i64>,
    ) -> DbResult<DeleteOutcome> {
        let hex_id = id.to_hex();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

        let existing: Option<(u8, i64, String, i64)> = tx
            .query_row(
                "SELECT type, rev, blob_path, deleted FROM items WHERE user_id = ?1 AND id = ?2",
                params![user_id, hex_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        let Some((raw_type, current_rev, blob_path, deleted)) = existing else {
            return Err(ServerDbError::NotFound(format!("item {id}")));
        };

        if let Some(exp) = expected_rev {
            if exp != current_rev {
                return Err(ServerDbError::Conflict {
                    current_rev,
                    deleted: deleted != 0,
                });
            }
        }

        if deleted != 0 {
            return Ok(DeleteOutcome {
                id,
                rev: current_rev,
            });
        }

        let new_rev = current_rev + 1;
        let now = now_ms();

        tx.execute(
            "UPDATE items SET rev = ?1, size = 0, updated = ?2, deleted = 1
             WHERE user_id = ?3 AND id = ?4",
            params![new_rev, now, user_id, hex_id],
        )?;

        tx.execute(
            "INSERT INTO changes(user_id, item_id, type, change, rev, updated)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                user_id,
                hex_id,
                raw_type,
                ChangeKind::Delete.as_u8(),
                new_rev,
                now,
            ],
        )?;

        tx.commit()?;

        let full_path = self.blobs_dir.join(blob_path);
        let _ = std::fs::remove_file(full_path);

        Ok(DeleteOutcome { id, rev: new_rev })
    }

    // ------------------------------------------------------------------------
    // Binary Blobs (/api/blobs/{id}) for Resource attachments (P2 ready)
    // ------------------------------------------------------------------------

    pub fn put_blob(&self, user_id: &str, id: JotId, data: &[u8]) -> DbResult<(i64, String)> {
        let hex_id = id.to_hex();
        let sha256 = hex::encode(Sha256::digest(data));
        let rel_path = PathBuf::from(user_id)
            .join("bin")
            .join(&hex_id[..2])
            .join(&hex_id);
        let full_path = self.blobs_dir.join(&rel_path);
        let now = now_ms();
        let size = data.len() as i64;

        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let prev_size: i64 = tx
            .query_row(
                "SELECT size FROM blobs WHERE user_id = ?1 AND id = ?2",
                params![user_id, hex_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        let delta = size.saturating_sub(prev_size);
        if delta > 0 {
            check_user_quota(&tx, user_id, delta)?;
        }

        write_atomic(&full_path, data)?;

        tx.execute(
            "INSERT INTO blobs(user_id, id, size, sha256, blob_path, updated)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(user_id, id) DO UPDATE SET
                size = excluded.size,
                sha256 = excluded.sha256,
                blob_path = excluded.blob_path,
                updated = excluded.updated",
            params![
                user_id,
                hex_id,
                size,
                sha256,
                rel_path.to_string_lossy().to_string(),
                now,
            ],
        )?;
        tx.commit()?;
        Ok((size, sha256))
    }

    pub fn get_blob(&self, user_id: &str, id: JotId) -> DbResult<Vec<u8>> {
        let blob_path: Option<String> = {
            let conn = self.lock()?;
            conn.query_row(
                "SELECT blob_path FROM blobs WHERE user_id = ?1 AND id = ?2",
                params![user_id, id.to_hex()],
                |r| r.get(0),
            )
            .optional()?
        };
        let Some(rel) = blob_path else {
            return Err(ServerDbError::NotFound(format!("blob {id}")));
        };
        Ok(std::fs::read(self.blobs_dir.join(rel))?)
    }

    pub fn delete_blob(&self, user_id: &str, id: JotId) -> DbResult<()> {
        let blob_path: Option<String> = {
            let conn = self.lock()?;
            let p = conn
                .query_row(
                    "SELECT blob_path FROM blobs WHERE user_id = ?1 AND id = ?2",
                    params![user_id, id.to_hex()],
                    |r| r.get(0),
                )
                .optional()?;
            conn.execute(
                "DELETE FROM blobs WHERE user_id = ?1 AND id = ?2",
                params![user_id, id.to_hex()],
            )?;
            p
        };
        if let Some(rel) = blob_path {
            let _ = std::fs::remove_file(self.blobs_dir.join(rel));
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Web UI Stats, Read-Only Note Viewer, Items Inspector & Maintenance
    // ------------------------------------------------------------------------

    pub fn get_user_stats(&self, user_id: &str) -> DbResult<UserStats> {
        let sync_info = self.get_sync_info(user_id)?;
        let conn = self.lock()?;
        let now = now_ms();
        let notes: i64 = conn.query_row(
            "SELECT COUNT(*) FROM items WHERE user_id = ?1 AND deleted = 0 AND type = ?2",
            params![user_id, ItemType::Note.as_u8()],
            |r| r.get(0),
        )?;
        let folders: i64 = conn.query_row(
            "SELECT COUNT(*) FROM items WHERE user_id = ?1 AND deleted = 0 AND type = ?2",
            params![user_id, ItemType::Folder.as_u8()],
            |r| r.get(0),
        )?;
        let tags: i64 = conn.query_row(
            "SELECT COUNT(*) FROM items WHERE user_id = ?1 AND deleted = 0 AND type = ?2",
            params![user_id, ItemType::Tag.as_u8()],
            |r| r.get(0),
        )?;
        let resources: i64 = conn.query_row(
            "SELECT COUNT(*) FROM items WHERE user_id = ?1 AND deleted = 0 AND type = ?2",
            params![user_id, ItemType::Resource.as_u8()],
            |r| r.get(0),
        )?;
        let total_items: i64 = conn.query_row(
            "SELECT COUNT(*) FROM items WHERE user_id = ?1 AND deleted = 0",
            [user_id],
            |r| r.get(0),
        )?;
        let (blob_count, blobs_bytes): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM blobs WHERE user_id = ?1",
            [user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let items_bytes: i64 = conn.query_row(
            "SELECT COALESCE(SUM(size), 0) FROM items WHERE user_id = ?1 AND deleted = 0",
            [user_id],
            |r| r.get(0),
        )?;
        let quota_bytes: i64 = conn
            .query_row(
                "SELECT quota_bytes FROM users WHERE id = ?1",
                [user_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let share_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM shares WHERE user_id = ?1 AND (expires_at IS NULL OR expires_at > ?2)",
            params![user_id, now],
            |r| r.get(0),
        )?;
        let active_sessions: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sessions WHERE user_id = ?1 AND expires > ?2",
            params![user_id, now],
            |r| r.get(0),
        )?;
        let last_sync_at: Option<i64> = conn.query_row(
            "SELECT MAX(updated) FROM items WHERE user_id = ?1",
            [user_id],
            |r| r.get(0),
        )?;

        Ok(UserStats {
            notes,
            folders,
            tags,
            resources,
            total_items,
            blob_count,
            used_bytes: items_bytes.saturating_add(blobs_bytes),
            quota_bytes,
            share_count,
            active_sessions,
            last_sync_at,
            e2ee_enabled: sync_info.e2ee_enabled,
        })
    }

    pub fn get_server_stats(&self) -> DbResult<ServerStats> {
        let conn = self.lock()?;
        let now = now_ms();
        let total_users: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        let admin_users: i64 =
            conn.query_row("SELECT COUNT(*) FROM users WHERE is_admin = 1", [], |r| {
                r.get(0)
            })?;
        let disabled_users: i64 = conn.query_row(
            "SELECT COUNT(*) FROM users WHERE is_disabled = 1",
            [],
            |r| r.get(0),
        )?;
        let oidc_users: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT user_id) FROM oidc_identities",
            [],
            |r| r.get(0),
        )?;
        let active_sessions: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sessions WHERE expires > ?1",
            [now],
            |r| r.get(0),
        )?;
        let (total_items, items_bytes): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM items WHERE deleted = 0",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let (total_blobs, blobs_bytes): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM blobs",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let total_shares: i64 = conn.query_row("SELECT COUNT(*) FROM shares", [], |r| r.get(0))?;
        let db_file_bytes = std::fs::metadata(&self.db_path)
            .map(|m| m.len())
            .unwrap_or(0);

        Ok(ServerStats {
            total_users,
            admin_users,
            disabled_users,
            oidc_users,
            active_sessions,
            total_items,
            total_blobs,
            total_shares,
            items_bytes,
            blobs_bytes,
            db_file_bytes,
        })
    }

    pub fn list_items_paginated(
        &self,
        user_id_filter: Option<&str>,
        type_filter: Option<u8>,
        page: usize,
        per_page: usize,
    ) -> DbResult<ItemsPage> {
        let per_page = per_page.clamp(10, 100);
        let page = page.max(1);
        let offset = ((page - 1) * per_page) as i64;
        let uid = user_id_filter.map(str::trim).filter(|s| !s.is_empty());

        let conn = self.lock()?;
        let mut where_parts: Vec<&str> = Vec::new();
        let mut bind_vals: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(u) = uid {
            where_parts.push("i.user_id = ?");
            bind_vals.push(rusqlite::types::Value::Text(u.to_string()));
        }
        if let Some(t) = type_filter {
            where_parts.push("i.type = ?");
            bind_vals.push(rusqlite::types::Value::Integer(i64::from(t)));
        }
        let where_sql = if where_parts.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", where_parts.join(" AND "))
        };

        let count_sql = format!("SELECT COUNT(*) FROM items i {where_sql}");
        let total: i64 = conn.query_row(
            &count_sql,
            rusqlite::params_from_iter(bind_vals.iter()),
            |r| r.get(0),
        )?;

        let data_sql = format!(
            "SELECT i.user_id, COALESCE(u.email, i.user_id), i.id, i.type, i.rev, i.size, i.updated, i.deleted
             FROM items i
             LEFT JOIN users u ON u.id = i.user_id
             {where_sql}
             ORDER BY i.updated DESC
             LIMIT ? OFFSET ?"
        );
        bind_vals.push(rusqlite::types::Value::Integer(per_page as i64));
        bind_vals.push(rusqlite::types::Value::Integer(offset));

        let mut stmt = conn.prepare(&data_sql)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(bind_vals.iter()), |r| {
                let del: i64 = r.get(7)?;
                Ok(AdminItemRow {
                    user_id: r.get(0)?,
                    user_email: r.get(1)?,
                    id: r.get(2)?,
                    item_type: r.get(3)?,
                    rev: r.get(4)?,
                    size: r.get(5)?,
                    updated: r.get(6)?,
                    deleted: del != 0,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(ItemsPage {
            rows,
            total,
            page,
            per_page,
        })
    }

    pub fn list_user_notes_readonly(
        &self,
        user_id: &str,
        folder_filter: Option<&str>,
        query: Option<&str>,
    ) -> DbResult<ReadOnlyNotesView> {
        let sync_info = self.get_sync_info(user_id)?;
        if sync_info.e2ee_enabled {
            return Ok(ReadOnlyNotesView {
                encrypted: true,
                folders: Vec::new(),
                notes: Vec::new(),
                total_notes: 0,
            });
        }

        let paths: Vec<(u8, String)> = {
            let conn = self.lock()?;
            let mut stmt = conn.prepare(
                "SELECT type, blob_path FROM items
                 WHERE user_id = ?1 AND deleted = 0 AND type IN (?2, ?3)",
            )?;
            let res = stmt
                .query_map(
                    params![user_id, ItemType::Note.as_u8(), ItemType::Folder.as_u8()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            res
        };

        let mut folders_map: HashMap<String, ReadOnlyFolder> = HashMap::new();
        let mut all_notes: Vec<(Note, String)> = Vec::new();
        let mut encrypted_found = false;

        for (_ty, rel) in paths {
            let Ok(bytes) = std::fs::read(self.blobs_dir.join(&rel)) else {
                continue;
            };
            let Ok(env) = serde_json::from_slice::<ItemEnvelope>(&bytes) else {
                continue;
            };
            match env {
                ItemEnvelope::Encrypted { .. } => {
                    encrypted_found = true;
                }
                ItemEnvelope::Plain { item_type, data } => match item_type {
                    ItemType::Folder => {
                        if let Ok(folder) = serde_json::from_value::<Folder>(data) {
                            let id = folder.id.to_hex();
                            folders_map.insert(
                                id.clone(),
                                ReadOnlyFolder {
                                    id,
                                    parent_id: folder.parent_id.map(|p| p.to_hex()),
                                    title: folder.title,
                                    note_count: 0,
                                },
                            );
                        }
                    }
                    ItemType::Note => {
                        if let Ok(note) = serde_json::from_value::<Note>(data) {
                            if note.deleted_time.is_some() {
                                continue;
                            }
                            let fid = note.parent_id.map(|p| p.to_hex()).unwrap_or_default();
                            all_notes.push((note, fid));
                        }
                    }
                    _ => {}
                },
            }
        }

        if encrypted_found && all_notes.is_empty() {
            return Ok(ReadOnlyNotesView {
                encrypted: true,
                folders: Vec::new(),
                notes: Vec::new(),
                total_notes: 0,
            });
        }

        for (_note, fid) in &all_notes {
            if let Some(f) = folders_map.get_mut(fid) {
                f.note_count += 1;
            }
        }

        let mut folders: Vec<ReadOnlyFolder> = folders_map.into_values().collect();
        folders.sort_by_key(|a| a.title.to_lowercase());

        let total_notes = all_notes.len();
        let q = query
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
        let folder_id_norm = folder_filter.map(str::trim).filter(|s| !s.is_empty());

        let mut notes: Vec<ReadOnlyNoteSummary> = all_notes
            .into_iter()
            .filter(|(n, fid)| {
                if let Some(want_f) = folder_id_norm {
                    if fid != want_f {
                        return false;
                    }
                }
                if let Some(needle) = &q {
                    return n.title.to_lowercase().contains(needle)
                        || n.body.to_lowercase().contains(needle);
                }
                true
            })
            .map(|(n, fid)| ReadOnlyNoteSummary {
                id: n.id.to_hex(),
                folder_id: fid,
                title: n.title,
                is_todo: n.is_todo,
                todo_completed: n.todo_completed.is_some(),
                updated_time: n.updated_time,
            })
            .collect();
        notes.sort_by_key(|a| std::cmp::Reverse(a.updated_time));

        Ok(ReadOnlyNotesView {
            encrypted: false,
            folders,
            notes,
            total_notes,
        })
    }

    pub fn get_user_note_readonly(
        &self,
        user_id: &str,
        note_id: JotId,
    ) -> DbResult<Option<ReadOnlyNoteDetail>> {
        let sync_info = self.get_sync_info(user_id)?;
        if sync_info.e2ee_enabled {
            return Ok(None);
        }
        let stored = match self.get_item(user_id, note_id) {
            Ok(item) => item,
            Err(ServerDbError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let ItemEnvelope::Plain {
            item_type: ItemType::Note,
            data,
        } = stored.envelope
        else {
            return Ok(None);
        };
        let note: Note = serde_json::from_value(data)?;
        if note.deleted_time.is_some() {
            return Ok(None);
        }
        let folder_title = match note
            .parent_id
            .and_then(|pid| self.get_item(user_id, pid).ok())
        {
            Some(f_item) => match f_item.envelope {
                ItemEnvelope::Plain {
                    item_type: ItemType::Folder,
                    data,
                } => serde_json::from_value::<Folder>(data)
                    .map(|f| f.title)
                    .unwrap_or_else(|_| "笔记本".to_string()),
                _ => "笔记本".to_string(),
            },
            None => "未分类".to_string(),
        };
        Ok(Some(ReadOnlyNoteDetail {
            id: note.id.to_hex(),
            folder_id: note.parent_id.map(|p| p.to_hex()).unwrap_or_default(),
            folder_title,
            title: note.title,
            body_md: note.body,
            is_todo: note.is_todo,
            todo_completed: note.todo_completed.is_some(),
            created_time: note.created_time,
            updated_time: note.updated_time,
        }))
    }

    pub fn get_user_resource_blob(
        &self,
        user_id: &str,
        resource_id: JotId,
    ) -> DbResult<(String, String, Vec<u8>)> {
        let bytes = self.get_blob(user_id, resource_id)?;
        let (filename, mime) = match self.get_item(user_id, resource_id) {
            Ok(item) => match item.envelope {
                ItemEnvelope::Plain {
                    item_type: ItemType::Resource,
                    data,
                } => match serde_json::from_value::<Resource>(data) {
                    Ok(res) => {
                        let name = if res.filename.trim().is_empty() {
                            res.title
                        } else {
                            res.filename
                        };
                        let m = if res.mime.trim().is_empty() {
                            "application/octet-stream".to_string()
                        } else {
                            res.mime
                        };
                        (name, m)
                    }
                    Err(_) => (resource_id.to_hex(), "application/octet-stream".to_string()),
                },
                _ => (resource_id.to_hex(), "application/octet-stream".to_string()),
            },
            Err(_) => (resource_id.to_hex(), "application/octet-stream".to_string()),
        };
        Ok((filename, mime, bytes))
    }

    pub fn prune_expired_sessions(&self) -> DbResult<usize> {
        let conn = self.lock()?;
        let now = now_ms();
        let n = conn.execute("DELETE FROM sessions WHERE expires <= ?1", [now])?;
        Ok(n)
    }

    pub fn prune_expired_shares(&self) -> DbResult<usize> {
        let now = now_ms();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let expired_ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT share_id FROM shares WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            )?;
            let res = stmt
                .query_map([now], |r| r.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            res
        };
        for sid in &expired_ids {
            tx.execute("DELETE FROM share_resources WHERE share_id = ?1", [sid])?;
            tx.execute("DELETE FROM shares WHERE share_id = ?1", [sid])?;
        }
        tx.commit()?;
        for sid in &expired_ids {
            let dir = self.blobs_dir.join("shares").join(sid);
            if dir.exists() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        Ok(expired_ids.len())
    }

    pub fn gc_orphan_files(&self) -> DbResult<(usize, u64)> {
        let referenced: HashSet<PathBuf> = {
            let conn = self.lock()?;
            let mut set = HashSet::new();
            let mut collect = |sql: &str| -> DbResult<()> {
                let mut stmt = conn.prepare(sql)?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                for row in rows {
                    let rel = row?;
                    if !rel.is_empty() {
                        set.insert(self.blobs_dir.join(rel));
                    }
                }
                Ok(())
            };
            collect("SELECT blob_path FROM items WHERE deleted = 0")?;
            collect("SELECT blob_path FROM blobs")?;
            collect("SELECT blob_path FROM share_resources")?;
            set
        };

        let mut removed_count = 0usize;
        let mut freed_bytes = 0u64;
        if self.blobs_dir.exists() {
            let mut stack = vec![self.blobs_dir.clone()];
            while let Some(dir) = stack.pop() {
                let Ok(entries) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        stack.push(path);
                    } else if path.is_file() && !referenced.contains(&path) {
                        let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                        if std::fs::remove_file(&path).is_ok() {
                            removed_count += 1;
                            freed_bytes = freed_bytes.saturating_add(sz);
                        }
                    }
                }
            }
        }
        Ok((removed_count, freed_bytes))
    }

    pub fn vacuum_database(&self) -> DbResult<()> {
        let conn = self.lock()?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Runtime Server Settings (OIDC & Quota) & Scheduled Maintenance Tasks
    // ------------------------------------------------------------------------

    pub fn load_or_seed_runtime_settings(&self, cfg: &Config) -> DbResult<RuntimeServerSettings> {
        let conn = self.lock()?;
        let stored: Option<String> = conn
            .query_row(
                "SELECT value FROM server_settings WHERE key = 'runtime_settings'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(raw) = stored {
            if let Ok(parsed) = serde_json::from_str::<RuntimeServerSettings>(&raw) {
                return Ok(parsed);
            }
        }
        Ok(RuntimeServerSettings::from_config(cfg))
    }

    pub fn save_runtime_settings(&self, settings: &RuntimeServerSettings) -> DbResult<()> {
        let json = serde_json::to_string(settings)?;
        let now = now_ms();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO server_settings(key, value, updated)
             VALUES ('runtime_settings', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated = excluded.updated",
            params![json, now],
        )?;
        Ok(())
    }

    pub fn list_tasks(&self) -> DbResult<Vec<TaskScheduleRow>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT task_key, enabled, interval_hours, last_run_at, last_status, last_summary
             FROM server_tasks",
        )?;
        let mut by_key: HashMap<String, TaskScheduleRow> = HashMap::new();
        let rows = stmt.query_map([], |r| {
            let key: String = r.get(0)?;
            let enabled: i64 = r.get(1)?;
            Ok(TaskScheduleRow {
                task_key: key,
                enabled: enabled != 0,
                interval_hours: r.get(2)?,
                last_run_at: r.get(3)?,
                last_status: r.get(4)?,
                last_summary: r.get(5)?,
            })
        })?;
        for row in rows {
            let r = row?;
            by_key.insert(r.task_key.clone(), r);
        }
        let order = ["prune_sessions", "prune_shares", "gc_orphans", "vacuum_db"];
        let mut out = Vec::with_capacity(order.len());
        for key in order {
            if let Some(r) = by_key.remove(key) {
                out.push(r);
            }
        }
        Ok(out)
    }

    pub fn update_task_schedule(
        &self,
        task_key: &str,
        enabled: bool,
        interval_hours: i64,
    ) -> DbResult<()> {
        if !matches!(
            task_key,
            "prune_sessions" | "prune_shares" | "gc_orphans" | "vacuum_db"
        ) {
            return Err(ServerDbError::BadRequest(format!(
                "未知定时任务: {task_key}"
            )));
        }
        let hours = interval_hours.clamp(1, 24 * 365);
        let conn = self.lock()?;
        conn.execute(
            "UPDATE server_tasks SET enabled = ?1, interval_hours = ?2 WHERE task_key = ?3",
            params![i64::from(enabled), hours, task_key],
        )?;
        Ok(())
    }

    pub fn run_task_and_record(&self, task_key: &str) -> DbResult<String> {
        let outcome: DbResult<String> = match task_key {
            "prune_sessions" => self
                .prune_expired_sessions()
                .map(|n| format!("已清理 {n} 条过期会话")),
            "prune_shares" => self
                .prune_expired_shares()
                .map(|n| format!("已清理 {n} 个过期分享")),
            "gc_orphans" => self.gc_orphan_files().map(|(files, bytes)| {
                format!("已回收 {files} 个孤立文件，释放 {}", fmt_bytes_short(bytes))
            }),
            "vacuum_db" => self
                .vacuum_database()
                .map(|()| "SQLite WAL 合并与 VACUUM 压缩完成".to_string()),
            _ => return Err(ServerDbError::BadRequest("未知维护任务".to_string())),
        };

        let now = now_ms();
        let (status, summary) = match &outcome {
            Ok(msg) => ("ok", msg.clone()),
            Err(e) => ("err", e.to_string()),
        };
        if let Ok(conn) = self.lock() {
            let _ = conn.execute(
                "UPDATE server_tasks
                 SET last_run_at = ?1, last_status = ?2, last_summary = ?3
                 WHERE task_key = ?4",
                params![now, status, summary, task_key],
            );
        }
        outcome
    }

    pub fn run_due_tasks(&self) -> Vec<(String, Result<String, String>)> {
        let Ok(tasks) = self.list_tasks() else {
            return Vec::new();
        };
        let now = now_ms();
        let mut results = Vec::new();
        for t in tasks {
            if !t.enabled || t.interval_hours <= 0 {
                continue;
            }
            let interval_ms = t.interval_hours.saturating_mul(3_600_000);
            let is_due = match t.last_run_at {
                None => true,
                Some(last) => now.saturating_sub(last) >= interval_ms,
            };
            if is_due {
                let res = self
                    .run_task_and_record(&t.task_key)
                    .map_err(|e| e.to_string());
                results.push((t.task_key, res));
            }
        }
        results
    }
}

fn fmt_bytes_short(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn migrate_server_schema(conn: &Connection) -> DbResult<()> {
    ensure_column(conn, "users", "is_admin", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(conn, "users", "is_disabled", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(conn, "users", "quota_bytes", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(conn, "sessions", "created", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(conn, "sessions", "last_used", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(conn, "sessions", "kind", "TEXT NOT NULL DEFAULT 'api'")?;
    ensure_column(conn, "sessions", "label", "TEXT NOT NULL DEFAULT ''")?;
    ensure_column(conn, "sessions", "csrf_token", "TEXT NOT NULL DEFAULT ''")?;
    // Seed default scheduled maintenance tasks (idempotent; preserves user customization).
    // Recommended frequencies:
    // - prune_sessions / prune_shares: every 24h (lightweight indexed SQL deletes)
    // - gc_orphans: every 7 days / 168h (scans blobs directory on disk)
    // - vacuum_db: every 30 days / 720h (rewrites SQLite DB file under write lock)
    let defaults = [
        ("prune_sessions", 1i64, 24i64),
        ("prune_shares", 1i64, 24i64),
        ("gc_orphans", 1i64, 168i64),
        ("vacuum_db", 1i64, 720i64),
    ];
    for (key, enabled, hours) in defaults {
        conn.execute(
            "INSERT OR IGNORE INTO server_tasks(task_key, enabled, interval_hours)
             VALUES (?1, ?2, ?3)",
            params![key, enabled, hours],
        )?;
    }
    Ok(())
}

fn ensure_column(conn: &Connection, table: &str, column: &str, ddl: &str) -> DbResult<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !cols.iter().any(|c| c == column) {
        conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {ddl}"),
            [],
        )?;
    }
    Ok(())
}

fn map_user_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserRecord> {
    let is_admin: i64 = r.get(3)?;
    let is_disabled: i64 = r.get(4)?;
    let pw_hash: String = r.get(6)?;
    let is_oidc: i64 = r.get(7)?;
    Ok(UserRecord {
        id: r.get(0)?,
        email: r.get(1)?,
        created: r.get(2)?,
        is_admin: is_admin != 0,
        is_disabled: is_disabled != 0,
        quota_bytes: r.get(5)?,
        is_oidc: is_oidc != 0,
        has_local_password: pw_hash != "!oidc-only" && !pw_hash.is_empty(),
    })
}

fn insert_session_row(
    conn: &Connection,
    user_id: &str,
    session_ttl_ms: i64,
    kind: &str,
    label: &str,
) -> DbResult<(String, String, i64)> {
    let mut token_bytes = [0u8; 32];
    let mut csrf_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut token_bytes);
    OsRng.fill_bytes(&mut csrf_bytes);
    let token = hex::encode(token_bytes);
    let csrf = hex::encode(csrf_bytes);
    let now = now_ms();
    let expires = now.saturating_add(session_ttl_ms);
    let short_label: String = label.trim().chars().take(80).collect();

    conn.execute(
        "INSERT INTO sessions(token, user_id, expires, created, last_used, kind, label, csrf_token)
         VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6, ?7)",
        params![token, user_id, expires, now, kind, short_label, csrf],
    )?;
    Ok((token, csrf, expires))
}

fn check_user_quota(conn: &Connection, user_id: &str, additional_bytes: i64) -> DbResult<()> {
    let limit: i64 = conn
        .query_row(
            "SELECT quota_bytes FROM users WHERE id = ?1",
            [user_id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    if limit <= 0 {
        return Ok(());
    }
    let items_used: i64 = conn.query_row(
        "SELECT COALESCE(SUM(size), 0) FROM items WHERE user_id = ?1 AND deleted = 0",
        [user_id],
        |r| r.get(0),
    )?;
    let blobs_used: i64 = conn.query_row(
        "SELECT COALESCE(SUM(size), 0) FROM blobs WHERE user_id = ?1",
        [user_id],
        |r| r.get(0),
    )?;
    let used = items_used.saturating_add(blobs_used);
    if used.saturating_add(additional_bytes) > limit {
        return Err(ServerDbError::QuotaExceeded { used, limit });
    }
    Ok(())
}

fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}
