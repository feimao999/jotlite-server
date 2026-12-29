//! Server configuration loaded from optional TOML file and environment variables.

use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OidcConfig {
    /// OIDC issuer URL (e.g. `https://auth.example.com/application/o/jotlite/`).
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Public base URL of this jot-server instance (e.g. `https://notes.example.com`),
    /// used to construct `{public_base_url}/api/auth/oidc/callback`.
    #[serde(default)]
    pub public_base_url: String,
    #[serde(default = "default_oidc_display_name")]
    pub display_name: String,
    #[serde(default = "default_oidc_scopes")]
    pub scopes: String,
    #[serde(default = "default_oidc_auto_provision")]
    pub auto_provision: bool,
}

fn default_oidc_display_name() -> String {
    "Authentik SSO".to_string()
}

fn default_oidc_scopes() -> String {
    "openid email profile".to_string()
}

fn default_oidc_auto_provision() -> bool {
    true
}

impl OidcConfig {
    pub fn is_enabled(&self) -> bool {
        !self.issuer.trim().is_empty()
            && !self.client_id.trim().is_empty()
            && !self.public_base_url.trim().is_empty()
    }

    pub fn redirect_uri(&self) -> String {
        format!(
            "{}/api/auth/oidc/callback",
            self.public_base_url.trim_end_matches('/')
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default = "default_session_ttl_days")]
    pub session_ttl_days: u64,
    #[serde(default = "default_max_body_mb")]
    pub max_body_mb: usize,
    #[serde(default)]
    pub cors_origin: Option<String>,
    #[serde(default)]
    pub admin_email: Option<String>,
    #[serde(default)]
    pub admin_password: Option<String>,
    #[serde(default = "default_admin_enabled")]
    pub admin_enabled: bool,
    #[serde(default = "default_timezone")]
    pub timezone: String,
    #[serde(default)]
    pub default_quota_mb: u64,
    #[serde(default)]
    pub oidc_admin_emails: Vec<String>,
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
}

fn default_admin_enabled() -> bool {
    true
}

fn default_timezone() -> String {
    "UTC".to_string()
}

fn default_listen() -> String {
    "0.0.0.0:22300".to_string()
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("./data")
}

fn default_session_ttl_days() -> u64 {
    90
}

fn default_max_body_mb() -> usize {
    50
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            data_dir: default_data_dir(),
            session_ttl_days: default_session_ttl_days(),
            max_body_mb: default_max_body_mb(),
            cors_origin: None,
            admin_email: None,
            admin_password: None,
            admin_enabled: default_admin_enabled(),
            timezone: default_timezone(),
            default_quota_mb: 0,
            oidc_admin_emails: Vec::new(),
            oidc: None,
        }
    }
}

impl Config {
    pub fn load(config_path: Option<&Path>) -> anyhow::Result<Self> {
        let mut cfg = if let Some(path) = config_path {
            let content = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read config file {}", path.display()))?;
            toml::from_str::<Config>(&content)
                .with_context(|| format!("failed to parse TOML config {}", path.display()))?
        } else if let Ok(env_path) = std::env::var("JOT_CONFIG") {
            let path = PathBuf::from(env_path);
            let content = std::fs::read_to_string(&path)
                .with_context(|| format!("failed to read config file {}", path.display()))?;
            toml::from_str::<Config>(&content)
                .with_context(|| format!("failed to parse TOML config {}", path.display()))?
        } else {
            Config::default()
        };

        if let Ok(listen) = std::env::var("JOT_LISTEN") {
            if !listen.trim().is_empty() {
                cfg.listen = listen;
            }
        }
        if let Ok(data_dir) = std::env::var("JOT_DATA_DIR") {
            if !data_dir.trim().is_empty() {
                cfg.data_dir = PathBuf::from(data_dir);
            }
        }
        if let Ok(ttl) = std::env::var("JOT_SESSION_TTL_DAYS") {
            if let Ok(parsed) = ttl.parse::<u64>() {
                cfg.session_ttl_days = parsed.max(1);
            }
        }
        if let Ok(max_mb) = std::env::var("JOT_MAX_BODY_MB") {
            if let Ok(parsed) = max_mb.parse::<usize>() {
                cfg.max_body_mb = parsed.max(1);
            }
        }
        if let Ok(cors) = std::env::var("JOT_CORS_ORIGIN") {
            if !cors.trim().is_empty() {
                cfg.cors_origin = Some(cors);
            }
        }
        if let Ok(admin_email) = std::env::var("JOT_ADMIN_EMAIL") {
            if !admin_email.trim().is_empty() {
                cfg.admin_email = Some(admin_email.trim().to_string());
            }
        }
        if let Ok(admin_pw) = std::env::var("JOT_ADMIN_PASSWORD") {
            if !admin_pw.is_empty() {
                cfg.admin_password = Some(admin_pw);
            }
        }
        if let Ok(admin_en) = std::env::var("JOT_ADMIN_ENABLED") {
            let low = admin_en.trim().to_ascii_lowercase();
            if matches!(low.as_str(), "0" | "false" | "no" | "off") {
                cfg.admin_enabled = false;
            } else if matches!(low.as_str(), "1" | "true" | "yes" | "on") {
                cfg.admin_enabled = true;
            }
        }
        if let Ok(tz) = std::env::var("TZ").or_else(|_| std::env::var("JOT_TZ")) {
            if !tz.trim().is_empty() {
                cfg.timezone = tz.trim().to_string();
            }
        }
        if let Ok(quota_mb) = std::env::var("JOT_DEFAULT_QUOTA_MB") {
            if let Ok(parsed) = quota_mb.trim().parse::<u64>() {
                cfg.default_quota_mb = parsed;
            }
        }
        if let Ok(raw_admins) = std::env::var("JOT_OIDC_ADMIN_EMAILS") {
            let list: Vec<String> = raw_admins
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            if !list.is_empty() {
                cfg.oidc_admin_emails = list;
            }
        }

        // OIDC environment overrides (Authentik or any standard OIDC provider)
        let env_issuer = std::env::var("JOT_OIDC_ISSUER").ok();
        let env_client_id = std::env::var("JOT_OIDC_CLIENT_ID").ok();
        let env_client_secret = std::env::var("JOT_OIDC_CLIENT_SECRET").ok();
        let env_public_url = std::env::var("JOT_OIDC_PUBLIC_BASE_URL").ok();
        let env_display_name = std::env::var("JOT_OIDC_DISPLAY_NAME").ok();
        let env_scopes = std::env::var("JOT_OIDC_SCOPES").ok();
        let env_auto_prov = std::env::var("JOT_OIDC_AUTO_PROVISION").ok();

        if env_issuer.is_some()
            || env_client_id.is_some()
            || env_client_secret.is_some()
            || env_public_url.is_some()
            || env_display_name.is_some()
            || env_scopes.is_some()
            || env_auto_prov.is_some()
        {
            let oidc = cfg.oidc.get_or_insert_with(|| OidcConfig {
                issuer: String::new(),
                client_id: String::new(),
                client_secret: None,
                public_base_url: String::new(),
                display_name: default_oidc_display_name(),
                scopes: default_oidc_scopes(),
                auto_provision: default_oidc_auto_provision(),
            });
            if let Some(v) = env_issuer.filter(|s| !s.trim().is_empty()) {
                oidc.issuer = v;
            }
            if let Some(v) = env_client_id.filter(|s| !s.trim().is_empty()) {
                oidc.client_id = v;
            }
            if let Some(v) = env_client_secret.filter(|s| !s.trim().is_empty()) {
                oidc.client_secret = Some(v);
            }
            if let Some(v) = env_public_url.filter(|s| !s.trim().is_empty()) {
                oidc.public_base_url = v;
            }
            if let Some(v) = env_display_name.filter(|s| !s.trim().is_empty()) {
                oidc.display_name = v;
            }
            if let Some(v) = env_scopes.filter(|s| !s.trim().is_empty()) {
                oidc.scopes = v;
            }
            if let Some(v) = env_auto_prov {
                let low = v.trim().to_ascii_lowercase();
                if matches!(low.as_str(), "0" | "false" | "no") {
                    oidc.auto_provision = false;
                } else if matches!(low.as_str(), "1" | "true" | "yes") {
                    oidc.auto_provision = true;
                }
            }
        }

        Ok(cfg)
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("jot-server.db")
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.data_dir.join("blobs")
    }
}
