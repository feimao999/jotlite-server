//! Server API, OIDC PKCE, public sharing, paginated delta, and Web Admin integration tests.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use jot_model::{
    AuthProvidersResponse, CreateShareRequest, DeltaResponse, ItemEnvelope, JotId, LoginRequest,
    Note, OidcPollResponse, OidcStartResponse, SessionResponse, ShareInfo, SharedResourceUpload,
    SyncInfo,
};
use jot_server::{build_router, AppState, Config, OidcConfig, ServerStore};
use reqwest::StatusCode;
use tempfile::TempDir;
use tokio::net::TcpListener;

struct TestServer {
    base_url: String,
    _dir: TempDir,
    store: Arc<ServerStore>,
}

async fn spawn_test_server() -> TestServer {
    spawn_test_server_with_oidc(None).await
}

async fn spawn_test_server_with_oidc(oidc: Option<OidcConfig>) -> TestServer {
    let dir = TempDir::new().unwrap();
    let cfg = Config {
        listen: "127.0.0.1:0".to_string(),
        data_dir: dir.path().to_path_buf(),
        session_ttl_days: 30,
        max_body_mb: 16,
        cors_origin: None,
        oidc,
        ..Config::default()
    };
    let store = Arc::new(
        ServerStore::open(&cfg.db_path(), &cfg.blobs_dir(), cfg.session_ttl_days).unwrap(),
    );
    let app = build_router(AppState::new(store.clone(), &cfg), &cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    TestServer {
        base_url: format!("http://{addr}"),
        _dir: dir,
        store,
    }
}

struct ApiClient {
    http: reqwest::Client,
    base_url: String,
    token: String,
}

impl ApiClient {
    async fn login(
        base_url: &str,
        email: &str,
        password: &str,
    ) -> Result<SessionResponse, StatusCode> {
        let http = reqwest::Client::new();
        let resp = http
            .post(format!("{base_url}/api/sessions"))
            .json(&LoginRequest {
                email: email.to_string(),
                password: password.to_string(),
            })
            .send()
            .await
            .unwrap();
        if resp.status().is_success() {
            Ok(resp.json::<SessionResponse>().await.unwrap())
        } else {
            Err(resp.status())
        }
    }

    async fn get_auth_providers(base_url: &str) -> AuthProvidersResponse {
        reqwest::Client::new()
            .get(format!("{base_url}/api/auth/providers"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn oidc_start(base_url: &str) -> OidcStartResponse {
        reqwest::Client::new()
            .post(format!("{base_url}/api/auth/oidc/start"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn oidc_poll(base_url: &str, flow_id: &str) -> OidcPollResponse {
        reqwest::Client::new()
            .get(format!("{base_url}/api/auth/oidc/poll/{flow_id}"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    fn new(base_url: &str, token: &str) -> Self {
        Self {
            http: reqwest::Client::new(),
            base_url: base_url.to_string(),
            token: token.to_string(),
        }
    }

    async fn get_info(&self) -> SyncInfo {
        self.http
            .get(format!("{}/api/info", self.base_url))
            .header("X-API-AUTH", &self.token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn logout(&self) {
        self.http
            .delete(format!("{}/api/sessions/current", self.base_url))
            .header("X-API-AUTH", &self.token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }

    async fn create_share(&self, req: &CreateShareRequest) -> ShareInfo {
        self.http
            .post(format!("{}/api/shares", self.base_url))
            .header("X-API-AUTH", &self.token)
            .json(req)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn list_shares(&self, note_id: Option<JotId>) -> Vec<ShareInfo> {
        let mut url = format!("{}/api/shares", self.base_url);
        if let Some(id) = note_id {
            url.push_str(&format!("?note_id={}", id.to_hex()));
        }
        self.http
            .get(url)
            .header("X-API-AUTH", &self.token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn delete_share(&self, share_id: &str) {
        self.http
            .delete(format!("{}/api/shares/{share_id}", self.base_url))
            .header("X-API-AUTH", &self.token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
}

#[tokio::test]
async fn server_api_auth_if_match_delta_info_and_blobs() {
    let srv = spawn_test_server().await;
    srv.store
        .create_user("alice@example.com", "secret-pass-123")
        .unwrap();

    let http = reqwest::Client::new();

    // Ping succeeds without auth
    let ping = http
        .get(format!("{}/api/ping", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(ping.status(), StatusCode::OK);

    // Unauthenticated delta fails with 401
    let unauth = http
        .get(format!("{}/api/items/delta?cursor=0", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Bad password fails
    assert!(
        ApiClient::login(&srv.base_url, "alice@example.com", "wrong")
            .await
            .is_err()
    );

    // Valid login succeeds
    let session = ApiClient::login(&srv.base_url, "alice@example.com", "secret-pass-123")
        .await
        .unwrap();
    let token = session.token.clone();

    // Info GET / PUT
    let client = ApiClient::new(&srv.base_url, &token);
    let info = client.get_info().await;
    assert_eq!(info.version, 1);
    assert!(!info.e2ee_enabled);

    let updated_info = SyncInfo {
        version: 1,
        e2ee_enabled: false,
        active_master_key_id: None,
        master_keys: vec![],
    };
    let put_info = http
        .put(format!("{}/api/info", srv.base_url))
        .header("X-API-AUTH", &token)
        .json(&updated_info)
        .send()
        .await
        .unwrap();
    assert_eq!(put_info.status(), StatusCode::OK);

    // PUT item with If-Match: 0 creates rev 1
    let note = Note::new(None, "API 测试", "内容 v1");
    let env = ItemEnvelope::from_note(&note).unwrap();
    let r1 = http
        .put(format!("{}/api/items/{}", srv.base_url, note.id.to_hex()))
        .header("X-API-AUTH", &token)
        .header("If-Match", "0")
        .json(&env)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    // PUT with stale If-Match: 0 returns 412 Precondition Failed
    let r_conflict = http
        .put(format!("{}/api/items/{}", srv.base_url, note.id.to_hex()))
        .header("X-API-AUTH", &token)
        .header("If-Match", "0")
        .json(&env)
        .send()
        .await
        .unwrap();
    assert_eq!(r_conflict.status(), StatusCode::PRECONDITION_FAILED);

    // PUT with matching If-Match: 1 succeeds -> rev 2
    let r2 = http
        .put(format!("{}/api/items/{}", srv.base_url, note.id.to_hex()))
        .header("X-API-AUTH", &token)
        .header("If-Match", "1")
        .json(&env)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    // DELETE with stale If-Match: 1 returns 412
    let del_conflict = http
        .delete(format!("{}/api/items/{}", srv.base_url, note.id.to_hex()))
        .header("X-API-AUTH", &token)
        .header("If-Match", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(del_conflict.status(), StatusCode::PRECONDITION_FAILED);

    // DELETE with matching If-Match: 2 succeeds
    let del_ok = http
        .delete(format!("{}/api/items/{}", srv.base_url, note.id.to_hex()))
        .header("X-API-AUTH", &token)
        .header("If-Match", "2")
        .send()
        .await
        .unwrap();
    assert_eq!(del_ok.status(), StatusCode::OK);

    // Binary blob PUT / GET
    let blob_id = JotId::new();
    let payload = b"binary-attachment-payload-bytes".to_vec();
    let put_b = http
        .put(format!("{}/api/blobs/{}", srv.base_url, blob_id.to_hex()))
        .header("X-API-AUTH", &token)
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put_b.status(), StatusCode::OK);

    let got_b = http
        .get(format!("{}/api/blobs/{}", srv.base_url, blob_id.to_hex()))
        .header("X-API-AUTH", &token)
        .send()
        .await
        .unwrap();
    assert_eq!(got_b.status(), StatusCode::OK);
    assert_eq!(got_b.bytes().await.unwrap().as_ref(), payload.as_slice());

    // Logout revokes token
    client.logout().await;
    let after_logout = http
        .get(format!("{}/api/info", srv.base_url))
        .header("X-API-AUTH", &token)
        .send()
        .await
        .unwrap();
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn paginated_delta_over_200_items() {
    let srv = spawn_test_server().await;
    srv.store
        .create_user("bulk@example.com", "bulk-pass-123")
        .unwrap();

    let sess = ApiClient::login(&srv.base_url, "bulk@example.com", "bulk-pass-123")
        .await
        .unwrap();
    let http = reqwest::Client::new();

    for i in 0..230 {
        let note = Note::new(None, format!("Bulk Note #{i:03}"), format!("body {i}"));
        let env = ItemEnvelope::from_note(&note).unwrap();
        let resp = http
            .put(format!("{}/api/items/{}", srv.base_url, note.id.to_hex()))
            .header("X-API-AUTH", &sess.token)
            .header("If-Match", "0")
            .json(&env)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let mut cursor = 0i64;
    let mut total = 0usize;
    let mut pages = 0usize;
    loop {
        let page: DeltaResponse = http
            .get(format!(
                "{}/api/items/delta?cursor={cursor}&limit=100",
                srv.base_url
            ))
            .header("X-API-AUTH", &sess.token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        total += page.items.len();
        cursor = page.cursor;
        pages += 1;
        if !page.has_more {
            break;
        }
    }

    assert_eq!(total, 230);
    assert!(pages >= 3);
}

#[tokio::test]
async fn public_note_sharing_renders_html_resources_and_supports_revocation() {
    let srv = spawn_test_server().await;
    srv.store
        .create_user("sharer@example.com", "share-pass-123")
        .unwrap();

    let sess = ApiClient::login(&srv.base_url, "sharer@example.com", "share-pass-123")
        .await
        .unwrap();
    let client = ApiClient::new(&srv.base_url, &sess.token);

    let note_id = JotId::new();
    let res_id = JotId::new();
    let img_bytes = b"\x89PNG\r\n\x1a\nfake-png-bytes".to_vec();

    let body_md = format!(
        "# 公开文档\n\n内嵌图片：![示意图](:/{})\n\n<script>alert('xss')</script>\n\n- [x] 已完成",
        res_id.to_hex()
    );

    let created = client
        .create_share(&CreateShareRequest {
            note_id,
            title: "公开分享测试".to_string(),
            body_md,
            expires_in_secs: Some(3600),
            resources: vec![SharedResourceUpload {
                id: res_id,
                filename: "diagram.png".to_string(),
                mime: "image/png".to_string(),
                data_base64: STANDARD.encode(&img_bytes),
            }],
        })
        .await;

    assert!(created.url_path.starts_with("/s/"));
    assert!(created.expires_at.is_some());

    // Public reading page accessible without auth header, sanitizes XSS, rewrites image URL.
    let http = reqwest::Client::new();
    let page_resp = http
        .get(format!("{}{}", srv.base_url, created.url_path))
        .send()
        .await
        .unwrap();
    assert_eq!(page_resp.status(), StatusCode::OK);
    let html = page_resp.text().await.unwrap();
    assert!(html.contains("公开分享测试"));
    assert!(html.contains(&format!("/s/{}/r/{}", created.share_id, res_id.to_hex())));
    assert!(!html.contains("<script>alert"));

    // Embedded resource accessible without auth and carries security headers.
    let res_resp = http
        .get(format!(
            "{}/s/{}/r/{}",
            srv.base_url,
            created.share_id,
            res_id.to_hex()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(res_resp.status(), StatusCode::OK);
    assert_eq!(
        res_resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap(),
        "image/png"
    );
    assert_eq!(
        res_resp.bytes().await.unwrap().as_ref(),
        img_bytes.as_slice()
    );

    // Listing shares returns the active share; revoking makes public page return 404.
    let list = client.list_shares(Some(note_id)).await;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].share_id, created.share_id);

    client.delete_share(&created.share_id).await;
    let after_revoke = http
        .get(format!("{}{}", srv.base_url, created.url_path))
        .send()
        .await
        .unwrap();
    assert_eq!(after_revoke.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn oidc_pkce_login_flow_provisions_user_and_issues_session() {
    use axum::routing::{get, post};
    use axum::{Json, Router};

    // Spin up a minimal mock Authentik OIDC provider locally.
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_base = format!("http://{mock_addr}");
    let mock_base_for_disc = mock_base.clone();

    let mock_app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let base = mock_base_for_disc.clone();
                async move {
                    Json(serde_json::json!({
                        "issuer": base,
                        "authorization_endpoint": format!("{base}/authorize"),
                        "token_endpoint": format!("{base}/token"),
                        "userinfo_endpoint": format!("{base}/userinfo"),
                    }))
                }
            }),
        )
        .route(
            "/token",
            post(|| async {
                Json(serde_json::json!({
                    "access_token": "mock-access-token-xyz",
                    "token_type": "Bearer"
                }))
            }),
        )
        .route(
            "/userinfo",
            get(|| async {
                Json(serde_json::json!({
                    "sub": "authentik-user-001",
                    "email": "sso-user@example.com",
                    "preferred_username": "sso-user"
                }))
            }),
        );

    tokio::spawn(async move {
        axum::serve(mock_listener, mock_app).await.unwrap();
    });

    let srv = spawn_test_server_with_oidc(Some(OidcConfig {
        issuer: mock_base,
        client_id: "jotlite-client".to_string(),
        client_secret: Some("jotlite-secret".to_string()),
        public_base_url: "http://127.0.0.1:22300".to_string(),
        display_name: "Authentik".to_string(),
        scopes: "openid email profile".to_string(),
        auto_provision: true,
    }))
    .await;

    // 1. Discover providers
    let providers = ApiClient::get_auth_providers(&srv.base_url).await;
    assert!(providers.password);
    assert!(providers.oidc.enabled);
    assert_eq!(providers.oidc.display_name.as_deref(), Some("Authentik"));

    // 2. Start OIDC login flow -> pending on poll
    let started = ApiClient::oidc_start(&srv.base_url).await;
    assert!(started.auth_url.contains("code_challenge_method=S256"));
    assert_eq!(
        ApiClient::oidc_poll(&srv.base_url, &started.flow_id).await,
        OidcPollResponse::Pending
    );

    // Extract `state` parameter from auth_url and invoke server callback like Authentik would.
    let state_param = started
        .auth_url
        .split('&')
        .find_map(|kv| kv.strip_prefix("state="))
        .unwrap()
        .to_string();

    let http = reqwest::Client::new();
    let cb = http
        .get(format!(
            "{}/api/auth/oidc/callback?code=auth-code-123&state={state_param}",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cb.status(), StatusCode::OK);
    let cb_html = cb.text().await.unwrap();
    assert!(cb_html.contains("sso-user@example.com"));

    // 3. Poll returns completed session and immediately consumes the flow.
    let completed = ApiClient::oidc_poll(&srv.base_url, &started.flow_id).await;
    let session = match completed {
        OidcPollResponse::Completed { session } => session,
        other => panic!("expected Completed, got {other:?}"),
    };
    assert_eq!(session.email, "sso-user@example.com");

    // Re-polling the consumed flow returns Expired.
    assert_eq!(
        ApiClient::oidc_poll(&srv.base_url, &started.flow_id).await,
        OidcPollResponse::Expired
    );

    // 4. Returned session token works for normal sync API calls!
    let client = ApiClient::new(&srv.base_url, &session.token);
    let info = client.get_info().await;
    assert_eq!(info.version, 1);
}

fn extract_cookie_pair(resp: &reqwest::Response) -> Option<String> {
    for val in resp.headers().get_all(reqwest::header::SET_COOKIE) {
        if let Ok(s) = val.to_str() {
            if let Some(pair) = s.split(';').next() {
                if pair.starts_with("jot_session=") {
                    return Some(pair.to_string());
                }
            }
        }
    }
    None
}

fn extract_csrf_from_html(html: &str) -> String {
    let marker = "name=\"csrf\" value=\"";
    let start = html.find(marker).expect("csrf hidden input not found") + marker.len();
    let rest = &html[start..];
    let end = rest.find('"').expect("closing quote for csrf");
    rest[..end].to_string()
}

#[tokio::test]
async fn web_admin_console_user_promotion_local_admin_disable_quota_and_maintenance() {
    let srv = spawn_test_server().await;
    // Bootstrap single local admin (idempotent creation; syncs password when active)
    assert!(srv
        .store
        .ensure_admin_user("local-admin@example.com", "initial-pass-123")
        .unwrap());
    assert!(!srv
        .store
        .ensure_admin_user("local-admin@example.com", "super-secret-123")
        .unwrap());

    // Provision an OIDC user
    let (oidc_user, oidc_web_tok, _oidc_csrf, _exp) = srv
        .store
        .authenticate_oidc_with_meta(
            "https://auth.example.com",
            "sub-auth-1",
            "authentik-admin@example.com",
            true,
            0,
            false,
            "web",
            "Browser",
        )
        .unwrap();
    let oidc_cookie = format!("jot_session={oidc_web_tok}");

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Non-admin OIDC user cannot access /admin -> 403
    let r = http
        .get(format!("{}/admin", srv.base_url))
        .header(reqwest::header::COOKIE, &oidc_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // Local admin logs in via Web form
    let login_resp = http
        .post(format!("{}/login", srv.base_url))
        .form(&[
            ("email", "local-admin@example.com"),
            ("password", "super-secret-123"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
    let admin_cookie = extract_cookie_pair(&login_resp).expect("session cookie");

    // Load /admin/users and extract CSRF
    let users_html = http
        .get(format!("{}/admin/users", srv.base_url))
        .header(reqwest::header::COOKIE, &admin_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(users_html.contains("authentik-admin@example.com"));
    let admin_csrf = extract_csrf_from_html(&users_html);

    // Missing/wrong CSRF is rejected with 403
    let bad_csrf = http
        .post(format!(
            "{}/admin/users/{}/update",
            srv.base_url, oidc_user.id
        ))
        .header(reqwest::header::COOKIE, &admin_cookie)
        .form(&[("csrf", "invalid"), ("is_admin", "1"), ("quota_mb", "1")])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    // Promote Authentik user to admin + set 1 MB storage quota
    let promote = http
        .post(format!(
            "{}/admin/users/{}/update",
            srv.base_url, oidc_user.id
        ))
        .header(reqwest::header::COOKIE, &admin_cookie)
        .form(&[
            ("csrf", admin_csrf.as_str()),
            ("is_admin", "1"),
            ("quota_mb", "1"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(promote.status(), StatusCode::SEE_OTHER);

    // Now the Authentik user can open /admin/users, but CANNOT modify, disable, reset password, or delete
    // the Compose-managed local admin account!
    let oidc_admin_resp = http
        .get(format!("{}/admin/users", srv.base_url))
        .header(reqwest::header::COOKIE, &oidc_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(oidc_admin_resp.status(), StatusCode::OK);
    let oidc_admin_html = oidc_admin_resp.text().await.unwrap();
    assert!(oidc_admin_html.contains("Compose 托管"));
    let oidc_csrf = extract_csrf_from_html(&oidc_admin_html);

    let local_admin_id = srv
        .store
        .list_users()
        .unwrap()
        .into_iter()
        .find(|u| u.email == "local-admin@example.com")
        .unwrap()
        .id;
    let try_disable_local = http
        .post(format!(
            "{}/admin/users/{local_admin_id}/update",
            srv.base_url
        ))
        .header(reqwest::header::COOKIE, &oidc_cookie)
        .form(&[
            ("csrf", oidc_csrf.as_str()),
            ("is_admin", "1"),
            ("is_disabled", "1"),
            ("quota_mb", "0"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(try_disable_local.status(), StatusCode::SEE_OTHER);
    assert!(try_disable_local
        .headers()
        .get(reqwest::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("err="));

    let try_reset_local = http
        .post(format!(
            "{}/admin/users/{local_admin_id}/reset-password",
            srv.base_url
        ))
        .header(reqwest::header::COOKIE, &oidc_cookie)
        .form(&[("csrf", oidc_csrf.as_str()), ("new_password", "hacked1234")])
        .send()
        .await
        .unwrap();
    assert_eq!(try_reset_local.status(), StatusCode::SEE_OTHER);
    assert!(try_reset_local
        .headers()
        .get(reqwest::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("err="));

    let try_delete_local = http
        .post(format!(
            "{}/admin/users/{local_admin_id}/delete",
            srv.base_url
        ))
        .header(reqwest::header::COOKIE, &oidc_cookie)
        .form(&[("csrf", oidc_csrf.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(try_delete_local.status(), StatusCode::SEE_OTHER);
    assert!(try_delete_local
        .headers()
        .get(reqwest::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("err="));

    // Local admin is STILL enabled and intact after Web UI attempts by Authentik Admin
    assert!(srv
        .store
        .authenticate("local-admin@example.com", "super-secret-123")
        .is_ok());

    // Disabling via Compose (JOT_ADMIN_ENABLED=false) disables it & revokes sessions
    srv.store
        .sync_managed_local_admin("local-admin@example.com", "super-secret-123", false)
        .unwrap();
    assert!(srv
        .store
        .authenticate("local-admin@example.com", "super-secret-123")
        .is_err());

    // Re-enabling via Compose (JOT_ADMIN_ENABLED=true) with a new password works immediately
    srv.store
        .sync_managed_local_admin("local-admin@example.com", "rotated-pass-456", true)
        .unwrap();
    assert!(srv
        .store
        .authenticate("local-admin@example.com", "rotated-pass-456")
        .is_ok());

    // Quota enforcement: 1 MB quota blocks a 1.5 MB blob upload with 413
    let (_, oidc_api_tok, _) = srv
        .store
        .authenticate_oidc(
            "https://auth.example.com",
            "sub-auth-1",
            "authentik-admin@example.com",
            true,
        )
        .unwrap();
    let big_blob = vec![b'A'; 1_500_000];
    let blob_id = JotId::new();
    let put_big = http
        .put(format!("{}/api/blobs/{blob_id}", srv.base_url))
        .header("X-API-AUTH", &oidc_api_tok)
        .body(big_blob)
        .send()
        .await
        .unwrap();
    assert_eq!(put_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Maintenance task: orphan blob GC deletes unreferenced file
    let orphan_path = srv._dir.path().join("blobs").join("orphan-garbage.bin");
    std::fs::write(&orphan_path, b"unused-bytes").unwrap();
    assert!(orphan_path.exists());
    let gc_resp = http
        .post(format!("{}/admin/tasks/run", srv.base_url))
        .header(reqwest::header::COOKIE, &oidc_cookie)
        .form(&[("csrf", oidc_csrf.as_str()), ("task", "gc_orphans")])
        .send()
        .await
        .unwrap();
    assert_eq!(gc_resp.status(), StatusCode::SEE_OTHER);
    assert!(!orphan_path.exists());
}

#[tokio::test]
async fn web_readonly_notes_and_e2ee_protection() {
    let srv = spawn_test_server().await;
    let user_a = srv.store.create_user("a@example.com", "pass-a").unwrap();
    let _user_b = srv.store.create_user("b@example.com", "pass-b").unwrap();

    // Seed plaintext folder, note, and binary image resource for user A
    let folder = jot_model::Folder::new("工作日志", None);
    let res_id = JotId::new();
    let mut note = Note::new(
        Some(folder.id),
        "周报总结",
        format!("你好世界\n\n![pic](:/{})", res_id.to_hex()),
    );
    note.is_todo = false;
    let now = jot_model::now_ms();
    let resource = jot_model::Resource {
        id: res_id,
        title: "pic.png".to_string(),
        mime: "image/png".to_string(),
        filename: "pic.png".to_string(),
        file_extension: "png".to_string(),
        size: 4,
        sha256: Some("00".to_string()),
        created_time: now,
        updated_time: now,
        user_created_time: now,
        user_updated_time: now,
        encryption_applied: false,
        blob_updated_time: Some(now),
    };
    srv.store
        .put_item(
            &user_a.id,
            folder.id,
            None,
            &ItemEnvelope::from_folder(&folder).unwrap(),
        )
        .unwrap();
    srv.store
        .put_item(
            &user_a.id,
            note.id,
            None,
            &ItemEnvelope::from_note(&note).unwrap(),
        )
        .unwrap();
    srv.store
        .put_item(
            &user_a.id,
            res_id,
            None,
            &ItemEnvelope::from_resource(&resource).unwrap(),
        )
        .unwrap();
    srv.store.put_blob(&user_a.id, res_id, b"PNG!").unwrap();

    let (_, tok_a, _, _) = srv
        .store
        .authenticate_with_meta("a@example.com", "pass-a", "web", "Test")
        .unwrap();
    let (_, tok_b, _, _) = srv
        .store
        .authenticate_with_meta("b@example.com", "pass-b", "web", "Test")
        .unwrap();

    let http = reqwest::Client::new();
    let notes_html = http
        .get(format!("{}/notes/{}", srv.base_url, note.id.to_hex()))
        .header(reqwest::header::COOKIE, format!("jot_session={tok_a}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(notes_html.contains("工作日志"));
    assert!(notes_html.contains("周报总结"));
    assert!(notes_html.contains(&format!("/notes/r/{}", res_id.to_hex())));

    // Resource endpoint serves bytes to owner and 404 to another user
    let img_ok = http
        .get(format!("{}/notes/r/{}", srv.base_url, res_id.to_hex()))
        .header(reqwest::header::COOKIE, format!("jot_session={tok_a}"))
        .send()
        .await
        .unwrap();
    assert_eq!(img_ok.status(), StatusCode::OK);
    assert_eq!(img_ok.bytes().await.unwrap().as_ref(), b"PNG!");

    let img_other = http
        .get(format!("{}/notes/r/{}", srv.base_url, res_id.to_hex()))
        .header(reqwest::header::COOKIE, format!("jot_session={tok_b}"))
        .send()
        .await
        .unwrap();
    assert_eq!(img_other.status(), StatusCode::NOT_FOUND);

    // Enabling E2EE hides plaintext view and shows lock message
    let mut info = srv.store.get_sync_info(&user_a.id).unwrap();
    info.e2ee_enabled = true;
    srv.store.put_sync_info(&user_a.id, &info).unwrap();
    let e2ee_html = http
        .get(format!("{}/notes", srv.base_url))
        .header(reqwest::header::COOKIE, format!("jot_session={tok_a}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(e2ee_html.contains("端到端加密（E2EE）已开启"));
}

#[tokio::test]
async fn web_oidc_browser_login_sets_session_cookie_and_redirects_home() {
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_base = format!("http://{mock_addr}");
    let disc_base = mock_base.clone();

    let mock_router = axum::Router::new()
        .route(
            "/.well-known/openid-configuration",
            axum::routing::get(move || {
                let base = disc_base.clone();
                async move {
                    axum::Json(serde_json::json!({
                        "issuer": base,
                        "authorization_endpoint": format!("{base}/authorize"),
                        "token_endpoint": format!("{base}/token"),
                        "userinfo_endpoint": format!("{base}/userinfo"),
                    }))
                }
            }),
        )
        .route(
            "/token",
            axum::routing::post(|| async {
                axum::Json(serde_json::json!({
                    "access_token": "web-access-token",
                    "token_type": "Bearer"
                }))
            }),
        )
        .route(
            "/userinfo",
            axum::routing::get(|| async {
                axum::Json(serde_json::json!({
                    "sub": "authentik-web-sub",
                    "email": "web-sso@example.com"
                }))
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });

    let srv = spawn_test_server_with_oidc(Some(OidcConfig {
        issuer: mock_base,
        client_id: "jotlite-web".to_string(),
        client_secret: Some("secret".to_string()),
        public_base_url: "http://127.0.0.1:22300".to_string(),
        display_name: "Authentik".to_string(),
        scopes: "openid email profile".to_string(),
        auto_provision: true,
    }))
    .await;

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let start_resp = http
        .get(format!("{}/auth/oidc/login", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::SEE_OTHER);
    let auth_url = start_resp
        .headers()
        .get(reqwest::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let state_param = auth_url
        .split('&')
        .find_map(|kv| kv.strip_prefix("state="))
        .unwrap();

    // Callback completes WebBrowser mode, sets cookie, and redirects straight to /home!
    let cb = http
        .get(format!(
            "{}/api/auth/oidc/callback?code=web-code&state={state_param}",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cb.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        cb.headers().get(reqwest::header::LOCATION).unwrap(),
        "/home"
    );
    let web_cookie = extract_cookie_pair(&cb).expect("jot_session cookie");

    let home_html = http
        .get(format!("{}/home", srv.base_url))
        .header(reqwest::header::COOKIE, &web_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(home_html.contains("web-sso@example.com"));

    // Verify Secure cookie attribute honors X-Forwarded-Proto (not forced on plain HTTP LAN access)
    let srv_https_cfg = spawn_test_server_with_oidc(Some(OidcConfig {
        issuer: "https://auth.example.com".to_string(),
        client_id: "c".to_string(),
        client_secret: None,
        public_base_url: "https://notes.example.com".to_string(),
        display_name: "Authentik".to_string(),
        scopes: "openid email".to_string(),
        auto_provision: true,
    }))
    .await;
    srv_https_cfg
        .store
        .ensure_admin_user("admin@example.com", "pass123456")
        .unwrap();
    let plain_login = http
        .post(format!("{}/login", srv_https_cfg.base_url))
        .form(&[("email", "admin@example.com"), ("password", "pass123456")])
        .send()
        .await
        .unwrap();
    let plain_sc = plain_login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        !plain_sc.contains("Secure"),
        "plain HTTP login should not set Secure cookie: {plain_sc}"
    );

    let https_login = http
        .post(format!("{}/login", srv_https_cfg.base_url))
        .header("x-forwarded-proto", "https")
        .form(&[("email", "admin@example.com"), ("password", "pass123456")])
        .send()
        .await
        .unwrap();
    let https_sc = https_login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        https_sc.contains("Secure"),
        "HTTPS forwarded login must set Secure cookie: {https_sc}"
    );
}

#[tokio::test]
async fn web_admin_settings_hot_reload_oidc_tasks_and_timezone() {
    let dir = TempDir::new().unwrap();
    let cfg = Config {
        listen: "127.0.0.1:0".to_string(),
        data_dir: dir.path().to_path_buf(),
        session_ttl_days: 30,
        max_body_mb: 16,
        timezone: "Asia/Shanghai".to_string(),
        ..Config::default()
    };
    let store = Arc::new(
        ServerStore::open(&cfg.db_path(), &cfg.blobs_dir(), cfg.session_ttl_days).unwrap(),
    );
    store
        .sync_managed_local_admin("root@example.com", "root-secret-123", true)
        .unwrap();
    let app = build_router(AppState::new(store.clone(), &cfg), &cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Initially OIDC is disabled
    let providers_before: jot_model::AuthProvidersResponse = http
        .get(format!("{base_url}/api/auth/providers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!providers_before.oidc.enabled);

    // Log in as local admin
    let login = http
        .post(format!("{base_url}/login"))
        .form(&[
            ("email", "root@example.com"),
            ("password", "root-secret-123"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::SEE_OTHER);
    let cookie = extract_cookie_pair(&login).expect("session cookie");

    // Dashboard shows Asia/Shanghai timezone
    let dash_html = http
        .get(format!("{base_url}/admin"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dash_html.contains("Asia/Shanghai"));

    // Local admin cannot change own password via Web /profile/password
    let settings_html = http
        .get(format!("{base_url}/admin/settings"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let csrf = extract_csrf_from_html(&settings_html);

    let pw_attempt = http
        .post(format!("{base_url}/profile/password"))
        .header(reqwest::header::COOKIE, &cookie)
        .form(&[
            ("csrf", csrf.as_str()),
            ("current_password", "root-secret-123"),
            ("new_password", "other-pass-999"),
            ("confirm_password", "other-pass-999"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(pw_attempt.status(), StatusCode::SEE_OTHER);
    assert!(pw_attempt
        .headers()
        .get(reqwest::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("err="));

    // Save OIDC settings in /admin/settings/save -> hot-reloads immediately without restart!
    let save_resp = http
        .post(format!("{base_url}/admin/settings/save"))
        .header(reqwest::header::COOKIE, &cookie)
        .form(&[
            ("csrf", csrf.as_str()),
            ("oidc_enabled", "1"),
            (
                "oidc_issuer",
                "https://auth.example.com/application/o/jotlite/",
            ),
            ("oidc_client_id", "jotlite-client"),
            ("oidc_client_secret", "top-secret"),
            ("oidc_public_base_url", "https://notes.example.com"),
            ("oidc_display_name", "我的 Authentik"),
            ("oidc_scopes", "openid email profile"),
            ("oidc_auto_provision", "1"),
            ("default_quota_mb", "512"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(save_resp.status(), StatusCode::SEE_OTHER);
    assert!(save_resp
        .headers()
        .get(reqwest::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("ok="));

    let providers_after: jot_model::AuthProvidersResponse = http
        .get(format!("{base_url}/api/auth/providers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(providers_after.oidc.enabled);
    assert_eq!(
        providers_after.oidc.display_name.as_deref(),
        Some("我的 Authentik")
    );

    // Update task schedule and run a task manually; verify history persisted
    let sched_resp = http
        .post(format!("{base_url}/admin/tasks/schedule"))
        .header(reqwest::header::COOKIE, &cookie)
        .form(&[
            ("csrf", csrf.as_str()),
            ("task", "gc_orphans"),
            ("enabled", "1"),
            ("interval_hours", "72"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(sched_resp.status(), StatusCode::SEE_OTHER);

    let run_resp = http
        .post(format!("{base_url}/admin/tasks/run"))
        .header(reqwest::header::COOKIE, &cookie)
        .form(&[("csrf", csrf.as_str()), ("task", "prune_sessions")])
        .send()
        .await
        .unwrap();
    assert_eq!(run_resp.status(), StatusCode::SEE_OTHER);

    let tasks_html = http
        .get(format!("{base_url}/admin/tasks"))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(tasks_html.contains("上次成功"));
    assert!(tasks_html.contains("已清理"));
    let gc_row = store
        .list_tasks()
        .unwrap()
        .into_iter()
        .find(|t| t.task_key == "gc_orphans")
        .unwrap();
    assert!(gc_row.enabled);
    assert_eq!(gc_row.interval_hours, 72);
}
