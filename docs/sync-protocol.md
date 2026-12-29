# JotLite Sync Protocol (v1)

JotLite borrows Joplin Server's item-level synchronization model and cursor-based incremental `delta` feed, while replacing sync locks with **optimistic concurrency (`rev` + `If-Match`)**, adding a **batch upload endpoint**, and separating lightweight JSON item metadata from raw binary attachment blobs.

## Authentication

- `POST /api/sessions`
  - Request: `{ "email": "user@example.com", "password": "..." }`
  - Response: `{ "token": "<64-hex>", "user_id": "...", "email": "...", "expires_at": <epoch_ms> }`
- All authenticated endpoints require header: `X-API-AUTH: <token>`.
- Sessions default to a 90-day sliding TTL (auto-renewed past the halfway point).
- `DELETE /api/sessions/current` revokes the active token.

## Item Identifiers & Envelopes

- Every item uses a 128-bit ID serialized as 32 lowercase hex characters (UUID v4 without hyphens), preserving compatibility with Joplin `:/<id>` internal links.
- `ItemType` numeric codes align with Joplin:
  - `1`: Note
  - `2`: Folder (Notebook)
  - `4`: Resource (Attachment metadata)
  - `5`: Tag
  - `6`: NoteTag
  - `9`: MasterKey
  - `13`: Revision (Note history snapshot)
- Wire payload is a tagged JSON `ItemEnvelope`:
  - `{"format": "plain", "item_type": 1, "data": { ... }}`
  - `{"format": "encrypted", "item_type": 1, "master_key_id": "...", "nonce": "<b64-12B>", "ciphertext": "<b64-aes256gcm>"}`
    - AAD: `jotlite:item:v1:<item_id>:<item_type>:<master_key_id>`
- Binary attachment blobs (`/api/blobs/{id}`) when E2EE is enabled use compact `JOTE` framing:
  - `b"JOTE" (4B) || version=1 (1B) || master_key_id (16B) || nonce (12B) || aes256gcm_ciphertext_with_tag`
  - AAD: `jotlite:blob:v1:<resource_id>:<master_key_id>`
- Master keys (random 256-bit) are wrapped with Argon2id (32 MiB, t=3, p=1) + AES-256-GCM and synced via `GET / PUT /api/info`.

## Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/ping` | Health check (`200 OK`) |
| `POST` | `/api/sessions` | Authenticate with email + password and issue a session token |
| `DELETE` | `/api/sessions/current` | Revoke current session token |
| `GET / PUT` | `/api/info` | Read/write sync target metadata (`version`, E2EE master keys) |
| `GET` | `/api/items/delta?cursor=X&limit=200` | Fetch monotonic change log entries with `seq > cursor` |
| `GET` | `/api/items/{id}` | Fetch item envelope, `rev`, and `updated` timestamp (`404` if missing/deleted) |
| `PUT` | `/api/items/{id}` | Create or update item; optional `If-Match: <rev>` (`0` for new items). Returns `412` on revision mismatch |
| `DELETE` | `/api/items/{id}` | Soft-delete item (tombstone + `delete` change log entry); optional `If-Match: <rev>` |
| `POST` | `/api/batch` | Execute up to 500 `put`/`delete` operations with per-item `expected_rev` and per-item `ok` / `conflict` / `not_found` results |
| `PUT / GET / DELETE` | `/api/blobs/{id}` | Upload, download, or delete binary attachment blobs (separated from JSON metadata) |

## Optimistic Concurrency & Conflict Resolution

1. Client pushes locally dirty items via `POST /api/batch` (folders before notes), passing `expected_rev` (0 for newly created items, or last synced `rev`).
2. If the server's `current_rev != expected_rev`, the server rejects that item with `conflict` (or HTTP `412` on single-item `PUT`/`DELETE`) without corrupting remote data.
3. On note conflict, the client clones its local version into a new note inside the `冲突` (Conflicts) notebook (`is_conflict = true`, `conflict_original_id = <orig_id>`), clears the dirty flag on the original ID, and applies the server's authoritative version during the pull phase.
4. Client pulls remote changes via `GET /api/items/delta?cursor=X&limit=200` until `has_more == false`, skips items whose `(id, rev)` already matches clean local `sync_state`, fetches changed items with bounded concurrency (4 requests in flight), and commits each page + updated `cursor` atomically inside one SQLite transaction.
