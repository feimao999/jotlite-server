//! Shared data models, identifiers, and sync protocol DTOs for JotLite.
//!
//! Designed to align conceptually with Joplin's item model while using
//! lightweight JSON envelopes and optimistic concurrency (`rev` + `If-Match`).

use std::fmt;
use std::str::FromStr;

use chrono::Utc;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use uuid::Uuid;

pub const SYNC_PROTOCOL_VERSION: u32 = 1;

/// Returns the current UTC timestamp in milliseconds since Unix epoch.
#[inline]
pub fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

/// Errors produced when parsing or converting JotLite model types.
#[derive(Debug, Error)]
pub enum ModelError {
    #[error("invalid JotId: {0}")]
    InvalidId(String),
    #[error("unknown item type: {0}")]
    UnknownItemType(u8),
    #[error("unknown change kind: {0}")]
    UnknownChangeKind(u8),
}

/// 128-bit identifier formatted as 32-char lowercase hex (compatible with Joplin `:/id` links).
/// Accepts both 32-char hex and hyphenated UUID strings when deserializing or parsing.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct JotId(Uuid);

impl JotId {
    /// Generates a new random v4 identifier.
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    /// Creates a `JotId` from an existing `Uuid`.
    pub fn from_uuid(u: Uuid) -> Self {
        Self(u)
    }

    /// Returns the underlying `Uuid`.
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }

    /// Returns the canonical 32-character lowercase hex string (no hyphens).
    pub fn to_hex(&self) -> String {
        self.0.simple().to_string()
    }
}

impl Default for JotId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for JotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.simple())
    }
}

impl fmt::Debug for JotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JotId({})", self.0.simple())
    }
}

impl FromStr for JotId {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        Uuid::parse_str(trimmed)
            .map(Self)
            .map_err(|_| ModelError::InvalidId(s.to_string()))
    }
}

impl Serialize for JotId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for JotId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        JotId::from_str(&s).map_err(serde::de::Error::custom)
    }
}

/// Item type discriminants aligned with Joplin's numeric item type codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ItemType {
    Note = 1,
    Folder = 2,
    Resource = 4,
    Tag = 5,
    NoteTag = 6,
    MasterKey = 9,
    Revision = 13,
}

impl ItemType {
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for ItemType {
    type Error = ModelError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Note),
            2 => Ok(Self::Folder),
            4 => Ok(Self::Resource),
            5 => Ok(Self::Tag),
            6 => Ok(Self::NoteTag),
            9 => Ok(Self::MasterKey),
            13 => Ok(Self::Revision),
            other => Err(ModelError::UnknownItemType(other)),
        }
    }
}

impl Serialize for ItemType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for ItemType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = u8::deserialize(deserializer)?;
        ItemType::try_from(raw).map_err(serde::de::Error::custom)
    }
}

/// Markup format for a note body (1 = Markdown, 2 = HTML), aligned with Joplin.
pub const MARKUP_MARKDOWN: u8 = 1;
pub const MARKUP_HTML: u8 = 2;

/// A Markdown (or HTML) note item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Note {
    pub id: JotId,
    pub parent_id: Option<JotId>,
    pub title: String,
    pub body: String,
    pub created_time: i64,
    pub updated_time: i64,
    pub user_created_time: i64,
    pub user_updated_time: i64,
    #[serde(default)]
    pub is_todo: bool,
    #[serde(default)]
    pub todo_due: Option<i64>,
    #[serde(default)]
    pub todo_completed: Option<i64>,
    #[serde(default)]
    pub is_conflict: bool,
    #[serde(default)]
    pub conflict_original_id: Option<JotId>,
    #[serde(default)]
    pub source_url: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub latitude: Option<f64>,
    #[serde(default)]
    pub longitude: Option<f64>,
    #[serde(default)]
    pub altitude: Option<f64>,
    #[serde(default = "default_markup_language")]
    pub markup_language: u8,
    #[serde(default)]
    pub order: f64,
    #[serde(default)]
    pub encryption_applied: bool,
    #[serde(default)]
    pub deleted_time: Option<i64>,
}

fn default_markup_language() -> u8 {
    MARKUP_MARKDOWN
}

impl Note {
    pub fn new(
        parent_id: Option<JotId>,
        title: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        let now = now_ms();
        Self {
            id: JotId::new(),
            parent_id,
            title: title.into(),
            body: body.into(),
            created_time: now,
            updated_time: now,
            user_created_time: now,
            user_updated_time: now,
            is_todo: false,
            todo_due: None,
            todo_completed: None,
            is_conflict: false,
            conflict_original_id: None,
            source_url: None,
            author: None,
            latitude: None,
            longitude: None,
            altitude: None,
            markup_language: MARKUP_MARKDOWN,
            order: 0.0,
            encryption_applied: false,
            deleted_time: None,
        }
    }
}

/// A notebook (folder), optionally nested under another folder.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Folder {
    pub id: JotId,
    pub parent_id: Option<JotId>,
    pub title: String,
    pub created_time: i64,
    pub updated_time: i64,
    pub user_created_time: i64,
    pub user_updated_time: i64,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub order: f64,
    #[serde(default)]
    pub encryption_applied: bool,
    #[serde(default)]
    pub deleted_time: Option<i64>,
}

impl Folder {
    pub fn new(title: impl Into<String>, parent_id: Option<JotId>) -> Self {
        let now = now_ms();
        Self {
            id: JotId::new(),
            parent_id,
            title: title.into(),
            created_time: now,
            updated_time: now,
            user_created_time: now,
            user_updated_time: now,
            icon: None,
            order: 0.0,
            encryption_applied: false,
            deleted_time: None,
        }
    }
}

/// A tag that can be attached to notes via `NoteTag`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tag {
    pub id: JotId,
    pub title: String,
    pub created_time: i64,
    pub updated_time: i64,
    pub user_created_time: i64,
    pub user_updated_time: i64,
    #[serde(default)]
    pub encryption_applied: bool,
}

impl Tag {
    pub fn new(title: impl Into<String>) -> Self {
        let now = now_ms();
        Self {
            id: JotId::new(),
            title: title.into(),
            created_time: now,
            updated_time: now,
            user_created_time: now,
            user_updated_time: now,
            encryption_applied: false,
        }
    }
}

/// Join item linking a `Note` and a `Tag`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteTag {
    pub id: JotId,
    pub note_id: JotId,
    pub tag_id: JotId,
    pub created_time: i64,
    pub updated_time: i64,
    #[serde(default)]
    pub encryption_applied: bool,
}

/// Metadata for an attachment/resource; binary payload is transferred via `/api/blobs/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub id: JotId,
    pub title: String,
    pub mime: String,
    pub filename: String,
    pub file_extension: String,
    pub size: i64,
    #[serde(default)]
    pub sha256: Option<String>,
    pub created_time: i64,
    pub updated_time: i64,
    pub user_created_time: i64,
    pub user_updated_time: i64,
    #[serde(default)]
    pub encryption_applied: bool,
    #[serde(default)]
    pub blob_updated_time: Option<i64>,
}

/// E2EE master key metadata (used in `/api/info` and P3 encryption).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasterKey {
    pub id: JotId,
    pub created_time: i64,
    pub updated_time: i64,
    pub source_application: String,
    pub encryption_method: u8,
    pub checksum: String,
    pub content: String,
}

/// Snapshot of a note's title and body at a point in time (note revision history).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revision {
    pub id: JotId,
    pub item_type: ItemType,
    pub item_id: JotId,
    pub title: String,
    pub body: String,
    pub created_time: i64,
    pub updated_time: i64,
    #[serde(default)]
    pub encryption_applied: bool,
}

/// Lightweight summary of a revision for the history list (omits full body).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionSummary {
    pub id: JotId,
    pub item_id: JotId,
    pub title: String,
    pub body_len: usize,
    pub created_time: i64,
}

/// Current E2EE state exposed to the UI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct E2eeStatus {
    pub enabled: bool,
    pub unlocked: bool,
    pub active_master_key_id: Option<JotId>,
    pub active_key_checksum: Option<String>,
    pub master_key_count: usize,
}

/// Lightweight note list entry (omits full `body` to minimize memory usage).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NoteSummary {
    pub id: JotId,
    pub parent_id: Option<JotId>,
    pub title: String,
    pub excerpt: String,
    pub updated_time: i64,
    pub user_updated_time: i64,
    pub is_todo: bool,
    pub todo_due: Option<i64>,
    pub todo_completed: Option<i64>,
    pub is_conflict: bool,
    #[serde(default)]
    pub order: f64,
}

/// Lightweight folder summary with note count for the notebook tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FolderSummary {
    pub id: JotId,
    pub parent_id: Option<JotId>,
    pub title: String,
    pub note_count: usize,
    pub updated_time: i64,
    #[serde(default)]
    pub last_note_updated_time: i64,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub order: f64,
}

/// Lightweight tag summary with attached note count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagSummary {
    pub id: JotId,
    pub title: String,
    pub note_count: usize,
    pub updated_time: i64,
}

/// Summary of a trashed note (for the Trash view).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrashedNoteSummary {
    pub id: JotId,
    pub parent_id: Option<JotId>,
    pub title: String,
    pub excerpt: String,
    pub deleted_time: i64,
    pub updated_time: i64,
}

/// Summary returned after importing from a Joplin JEX archive or Joplin SQLite database.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub folders: usize,
    pub notes: usize,
    pub tags: usize,
    pub note_tags: usize,
    pub resources: usize,
    pub skipped_encrypted: usize,
}

/// Summary returned after exporting notes to Markdown files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportReport {
    pub notes: usize,
    pub resources: usize,
    pub output_dir: String,
}

/// Full-text search match returned by `jot-core`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    pub note_id: JotId,
    pub parent_id: Option<JotId>,
    pub title: String,
    pub snippet: String,
    pub updated_time: i64,
    pub rank: f64,
    #[serde(default)]
    pub highlight_terms: Vec<String>,
    #[serde(default)]
    pub is_todo: bool,
    #[serde(default)]
    pub todo_due: Option<i64>,
    #[serde(default)]
    pub todo_completed: Option<i64>,
    #[serde(default)]
    pub is_conflict: bool,
}

/// Sort order for listing notes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteSort {
    #[default]
    UpdatedDesc,
    UpdatedAsc,
    CreatedDesc,
    CreatedAsc,
    TitleAsc,
    TitleDesc,
    OrderAsc,
    OrderDesc,
}

// ============================================================================
// Sync Protocol DTOs (v1)
// ============================================================================

/// Wire envelope stored by `jot-server` for every item.
/// Plain JSON in P1; `Encrypted` variant supports P3 E2EE without changing endpoints.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum ItemEnvelope {
    Plain {
        item_type: ItemType,
        data: serde_json::Value,
    },
    Encrypted {
        item_type: ItemType,
        master_key_id: JotId,
        nonce: String,
        ciphertext: String,
    },
}

impl ItemEnvelope {
    pub fn item_type(&self) -> ItemType {
        match self {
            ItemEnvelope::Plain { item_type, .. } => *item_type,
            ItemEnvelope::Encrypted { item_type, .. } => *item_type,
        }
    }

    pub fn from_note(note: &Note) -> serde_json::Result<Self> {
        Ok(Self::Plain {
            item_type: ItemType::Note,
            data: serde_json::to_value(note)?,
        })
    }

    pub fn from_folder(folder: &Folder) -> serde_json::Result<Self> {
        Ok(Self::Plain {
            item_type: ItemType::Folder,
            data: serde_json::to_value(folder)?,
        })
    }

    pub fn from_tag(tag: &Tag) -> serde_json::Result<Self> {
        Ok(Self::Plain {
            item_type: ItemType::Tag,
            data: serde_json::to_value(tag)?,
        })
    }

    pub fn from_note_tag(note_tag: &NoteTag) -> serde_json::Result<Self> {
        Ok(Self::Plain {
            item_type: ItemType::NoteTag,
            data: serde_json::to_value(note_tag)?,
        })
    }

    pub fn from_resource(resource: &Resource) -> serde_json::Result<Self> {
        Ok(Self::Plain {
            item_type: ItemType::Resource,
            data: serde_json::to_value(resource)?,
        })
    }

    pub fn from_revision(revision: &Revision) -> serde_json::Result<Self> {
        Ok(Self::Plain {
            item_type: ItemType::Revision,
            data: serde_json::to_value(revision)?,
        })
    }
}

/// Kind of change recorded in the server's monotonic change log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Create,
    Update,
    Delete,
}

impl ChangeKind {
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Create => 1,
            Self::Update => 2,
            Self::Delete => 3,
        }
    }
}

impl TryFrom<u8> for ChangeKind {
    type Error = ModelError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Create),
            2 => Ok(Self::Update),
            3 => Ok(Self::Delete),
            other => Err(ModelError::UnknownChangeKind(other)),
        }
    }
}

/// Login request body (`POST /api/sessions`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

/// Login response body (`POST /api/sessions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionResponse {
    pub token: String,
    pub user_id: String,
    pub email: String,
    pub expires_at: i64,
}

/// A single entry in a `GET /api/items/delta` page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaChange {
    pub seq: i64,
    pub id: JotId,
    #[serde(rename = "type")]
    pub item_type: ItemType,
    pub rev: i64,
    pub change: ChangeKind,
    pub updated: i64,
}

/// Response for `GET /api/items/delta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaResponse {
    pub items: Vec<DeltaChange>,
    pub cursor: i64,
    pub has_more: bool,
}

/// Response for `GET /api/items/{id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GetItemResponse {
    pub id: JotId,
    #[serde(rename = "type")]
    pub item_type: ItemType,
    pub rev: i64,
    pub updated: i64,
    pub envelope: ItemEnvelope,
}

/// Response for `PUT /api/items/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutItemResponse {
    pub id: JotId,
    pub rev: i64,
    pub updated: i64,
}

/// Response for `DELETE /api/items/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteItemResponse {
    pub id: JotId,
    pub rev: i64,
    pub deleted: bool,
}

/// Conflict body returned with HTTP 412 Precondition Failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictResponse {
    pub id: JotId,
    pub current_rev: i64,
    pub deleted: bool,
    pub message: String,
}

/// Single operation inside `POST /api/batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BatchOp {
    Put {
        id: JotId,
        expected_rev: Option<i64>,
        envelope: ItemEnvelope,
    },
    Delete {
        id: JotId,
        expected_rev: Option<i64>,
    },
}

/// Request body for `POST /api/batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchRequest {
    pub ops: Vec<BatchOp>,
}

/// Per-operation outcome inside `POST /api/batch` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BatchItemResult {
    Ok {
        id: JotId,
        rev: i64,
        updated: i64,
    },
    Conflict {
        id: JotId,
        current_rev: i64,
        deleted: bool,
    },
    NotFound {
        id: JotId,
    },
    Error {
        id: JotId,
        message: String,
    },
}

/// Response body for `POST /api/batch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchResponse {
    pub results: Vec<BatchItemResult>,
}

/// Sync target metadata (`GET / PUT /api/info`), analogous to Joplin's `info.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncInfo {
    pub version: u32,
    #[serde(default)]
    pub e2ee_enabled: bool,
    #[serde(default)]
    pub active_master_key_id: Option<JotId>,
    #[serde(default)]
    pub master_keys: Vec<MasterKey>,
}

impl Default for SyncInfo {
    fn default() -> Self {
        Self {
            version: SYNC_PROTOCOL_VERSION,
            e2ee_enabled: false,
            active_master_key_id: None,
            master_keys: Vec::new(),
        }
    }
}

// ============================================================================
// P5: Authentik / OIDC Authentication & Public Note Sharing DTOs
// ============================================================================

/// Advertised authentication methods from `GET /api/auth/providers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthProvidersResponse {
    pub password: bool,
    pub oidc: OidcProviderInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcProviderInfo {
    pub enabled: bool,
    #[serde(default)]
    pub display_name: Option<String>,
}

/// Response from `POST /api/auth/oidc/start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcStartResponse {
    pub flow_id: String,
    pub auth_url: String,
    pub expires_at: i64,
}

/// Polling status from `GET /api/auth/oidc/poll/{flow_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OidcPollResponse {
    Pending,
    Completed { session: SessionResponse },
    Expired,
    Error { message: String },
}

/// Embedded attachment payload uploaded alongside a public note share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedResourceUpload {
    pub id: JotId,
    pub filename: String,
    pub mime: String,
    /// Standard base64-encoded binary content.
    pub data_base64: String,
}

/// Request body for `POST /api/shares` to publish or refresh a public note snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateShareRequest {
    pub note_id: JotId,
    pub title: String,
    pub body_md: String,
    #[serde(default)]
    pub expires_in_secs: Option<i64>,
    #[serde(default)]
    pub resources: Vec<SharedResourceUpload>,
}

/// Metadata returned for a published note share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareInfo {
    pub share_id: String,
    pub note_id: JotId,
    pub title: String,
    /// Relative public URL path on the server (e.g. `/s/<share_id>`).
    pub url_path: String,
    pub created: i64,
    pub updated: i64,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

/// Extracts unique Joplin-style `:/<id>` resource/note IDs referenced in Markdown links.
pub fn extract_joplin_link_ids(markdown: &str) -> Vec<JotId> {
    let bytes = markdown.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'(' && i + 3 < bytes.len() && bytes[i + 1] == b':' && bytes[i + 2] == b'/' {
            let start = i + 3;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_hexdigit() || bytes[end] == b'-') {
                end += 1;
            }
            if end - start >= 32 {
                if let Ok(id) = JotId::from_str(&markdown[start..end]) {
                    if !out.contains(&id) {
                        out.push(id);
                    }
                }
            }
            i = end;
            continue;
        }
        let ch = markdown[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jot_id_serializes_to_32_hex_and_parses_both_formats() {
        let id = JotId::new();
        let hex = id.to_hex();
        assert_eq!(hex.len(), 32);
        assert!(!hex.contains('-'));

        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{hex}\""));

        let parsed_hex: JotId = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed_hex, id);

        let hyphenated = id.as_uuid().hyphenated().to_string();
        let parsed_hyph: JotId = hyphenated.parse().unwrap();
        assert_eq!(parsed_hyph, id);
    }

    #[test]
    fn item_type_roundtrips_as_numeric_code() {
        for ty in [
            ItemType::Note,
            ItemType::Folder,
            ItemType::Resource,
            ItemType::Tag,
            ItemType::NoteTag,
            ItemType::MasterKey,
        ] {
            let v = serde_json::to_value(ty).unwrap();
            assert_eq!(v.as_u64().unwrap(), ty.as_u8() as u64);
            let back: ItemType = serde_json::from_value(v).unwrap();
            assert_eq!(back, ty);
        }
    }

    #[test]
    fn item_envelope_roundtrips_note() {
        let note = Note::new(None, "测试笔记", "# Hello\n\n世界");
        let env = ItemEnvelope::from_note(&note).unwrap();
        let json = serde_json::to_string(&env).unwrap();
        let decoded: ItemEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, env);
    }
}
