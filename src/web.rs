//! Embedded server-rendered (SSR) Web UI & Admin Console for `jot-server`.
//!
//! Zero external CDN dependencies, zero JS frameworks — renders directly from Rust
//! so the static `scratch` Docker image stays ultra-small and works offline/on LAN.

use std::fmt::Write as _;
use std::str::FromStr;

use axum::body::Bytes;
use axum::extract::{Form, Path, Query, State};
use axum::http::header::{
    HeaderMap, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE, USER_AGENT,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use chrono::{TimeZone, Utc};
use chrono_tz::Tz;
use jot_model::{now_ms, ItemType, JotId};
use serde::Deserialize;

use crate::api::AppState;
use crate::config::OidcConfig;
use crate::db::{RuntimeServerSettings, ServerDbError, UserRecord};
use crate::oidc::OidcManager;
use crate::shares::render_markdown_with_prefix;

pub const SESSION_COOKIE_NAME: &str = "jot_session";

const WEB_CSP: &str = "default-src 'self'; img-src 'self' data: blob: https: http:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'self'";

pub fn web_routes() -> Router<AppState> {
    Router::new()
        .route("/", get(root_redirect))
        .route("/login", get(login_page).post(login_submit))
        .route("/auth/oidc/login", get(oidc_web_login))
        .route("/logout", post(logout_submit))
        .route("/home", get(home_page))
        .route("/notes", get(notes_page))
        .route("/notes/{note_id}", get(note_detail_page))
        .route("/notes/r/{resource_id}", get(note_resource_blob))
        .route("/shares", get(shares_page))
        .route("/shares/{share_id}/revoke", post(revoke_share_submit))
        .route("/profile", get(profile_page))
        .route("/profile/password", post(change_password_submit))
        .route(
            "/profile/sessions/{prefix}/revoke",
            post(revoke_session_submit),
        )
        .route(
            "/profile/sessions/revoke-others",
            post(revoke_other_sessions_submit),
        )
        .route("/admin", get(admin_dashboard_page))
        .route("/admin/users", get(admin_users_page))
        .route(
            "/admin/users/{user_id}/update",
            post(admin_update_user_submit),
        )
        .route(
            "/admin/users/{user_id}/reset-password",
            post(admin_reset_password_submit),
        )
        .route(
            "/admin/users/{user_id}/delete",
            post(admin_delete_user_submit),
        )
        .route("/admin/items", get(admin_items_page))
        .route("/admin/settings", get(admin_settings_page))
        .route("/admin/settings/save", post(admin_settings_save_submit))
        .route(
            "/admin/settings/test-oidc",
            post(admin_settings_test_oidc_submit),
        )
        .route("/admin/tasks", get(admin_tasks_page))
        .route("/admin/tasks/schedule", post(admin_task_schedule_submit))
        .route("/admin/tasks/run", post(admin_run_task_submit))
}

// ============================================================================
// Session Cookie & CSRF Helpers
// ============================================================================

struct WebSession {
    user: UserRecord,
    token: String,
    csrf: String,
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn load_web_session(state: &AppState, headers: &HeaderMap) -> Option<WebSession> {
    let token = extract_cookie(headers, SESSION_COOKIE_NAME)?;
    let (user, csrf, _kind) = state.store.verify_session_full(&token).ok()?;
    Some(WebSession { user, token, csrf })
}

fn is_https_request(_state: &AppState, headers: &HeaderMap) -> bool {
    if let Some(proto) = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
    {
        if proto
            .split(',')
            .next()
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"))
        {
            return true;
        }
    }
    if let Some(ssl) = headers.get("x-forwarded-ssl").and_then(|v| v.to_str().ok()) {
        if ssl.trim().eq_ignore_ascii_case("on") {
            return true;
        }
    }
    if let Some(fwd) = headers.get("forwarded").and_then(|v| v.to_str().ok()) {
        if fwd.to_ascii_lowercase().contains("proto=https") {
            return true;
        }
    }
    false
}

pub fn build_session_cookie(token: &str, max_age_secs: i64, secure: bool) -> String {
    let mut c = format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
        max_age_secs.max(0)
    );
    if secure {
        c.push_str("; Secure");
    }
    c
}

fn build_clear_cookie(secure: bool) -> String {
    let mut c = format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
    if secure {
        c.push_str("; Secure");
    }
    c
}

pub fn make_web_login_redirect_response(
    state: &AppState,
    headers: &HeaderMap,
    token: &str,
    expires_at: i64,
    dest: &str,
) -> Response {
    let ttl_secs = ((expires_at - now_ms()) / 1000).max(60);
    let cookie = build_session_cookie(token, ttl_secs, is_https_request(state, headers));
    let mut resp = Redirect::to(dest).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    resp
}

pub fn user_agent_label(headers: &HeaderMap, fallback: &str) -> String {
    let Some(ua) = headers.get(USER_AGENT).and_then(|v| v.to_str().ok()) else {
        return fallback.to_string();
    };
    let ua_low = ua.to_ascii_lowercase();
    let browser = if ua_low.contains("edg/") {
        "Edge"
    } else if ua_low.contains("firefox/") {
        "Firefox"
    } else if ua_low.contains("chrome/") || ua_low.contains("chromium/") {
        "Chrome"
    } else if ua_low.contains("safari/") {
        "Safari"
    } else if ua_low.contains("jotlite") {
        "JotLite Client"
    } else if ua_low.contains("reqwest") {
        "JotLite App"
    } else {
        return ua.chars().take(48).collect();
    };
    let os = if ua_low.contains("windows") {
        "Windows"
    } else if ua_low.contains("android") {
        "Android"
    } else if ua_low.contains("iphone") || ua_low.contains("ipad") {
        "iOS"
    } else if ua_low.contains("mac os") || ua_low.contains("macintosh") {
        "macOS"
    } else if ua_low.contains("linux") {
        "Linux"
    } else {
        ""
    };
    if os.is_empty() {
        browser.to_string()
    } else {
        format!("{browser} ({os})")
    }
}

fn verify_csrf(sess: &WebSession, submitted: &str) -> bool {
    !sess.csrf.is_empty()
        && sess.csrf.len() == submitted.len()
        && sess
            .csrf
            .bytes()
            .zip(submitted.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

fn html_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [
            (CONTENT_TYPE, "text/html; charset=utf-8"),
            (CONTENT_SECURITY_POLICY, WEB_CSP),
            (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Html(body),
    )
        .into_response()
}

fn redirect_with_flash(path: &str, ok: Option<&str>, err: Option<&str>) -> Response {
    let mut url = path.to_string();
    let sep = if url.contains('?') { '&' } else { '?' };
    if let Some(m) = ok {
        url.push(sep);
        url.push_str("ok=");
        url.push_str(&url_encode(m));
    } else if let Some(m) = err {
        url.push(sep);
        url.push_str("err=");
        url.push_str(&url_encode(m));
    }
    Redirect::to(&url).into_response()
}

fn forbidden_page(sess: &WebSession, message: &str) -> Response {
    let content = format!(
        r#"<div class="card"><h2>无访问权限</h2><p class="muted">{}</p><p><a class="btn" href="/home">返回首页</a></p></div>"#,
        esc(message)
    );
    html_response(
        StatusCode::FORBIDDEN,
        render_layout("无访问权限", Some(sess), "", &content, None, None),
    )
}

fn csrf_failed_response() -> Response {
    html_response(
        StatusCode::FORBIDDEN,
        render_layout(
            "安全校验失败",
            None,
            "",
            r#"<div class="card"><h2>安全令牌失效 (CSRF)</h2><p class="muted">请刷新页面后重试。</p><p><a class="btn" href="/home">返回首页</a></p></div>"#,
            None,
            None,
        ),
    )
}

// ============================================================================
// Routes: Auth
// ============================================================================

async fn root_redirect(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if load_web_session(&state, &headers).is_some() {
        Redirect::to("/home").into_response()
    } else {
        Redirect::to("/login").into_response()
    }
}

#[derive(Deserialize, Default)]
struct FlashQuery {
    ok: Option<String>,
    err: Option<String>,
}

async fn login_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(flash): Query<FlashQuery>,
) -> Response {
    if load_web_session(&state, &headers).is_some() {
        return Redirect::to("/home").into_response();
    }

    let rt = state.runtime_snapshot();
    let oidc_block = if let Some(mgr) = &rt.oidc {
        format!(
            r#"<a class="btn btn-primary btn-block" href="/auth/oidc/login">使用 {} 登录</a>
            <div class="divider"><span>或使用本地管理员账号</span></div>"#,
            esc(&mgr.display_name())
        )
    } else {
        String::new()
    };

    let content = format!(
        r#"<div class="login-wrap">
  <div class="card login-card">
    <div class="brand-hero">
      <div class="brand-badge">J</div>
      <div>
        <h1>JotLite Server</h1>
        <p class="muted">轻量级自建同步服务与管理后台</p>
      </div>
    </div>
    {oidc_block}
    <form method="post" action="/login" class="stack">
      <label class="field">
        <span>邮箱</span>
        <input type="email" name="email" required autocomplete="username" placeholder="admin@example.com" />
      </label>
      <label class="field">
        <span>密码</span>
        <input type="password" name="password" required autocomplete="current-password" placeholder="输入密码" />
      </label>
      <button type="submit" class="btn {btn_cls} btn-block">登录</button>
    </form>
  </div>
</div>"#,
        btn_cls = if rt.oidc.is_some() {
            "btn-secondary"
        } else {
            "btn-primary"
        }
    );

    html_response(
        StatusCode::OK,
        render_layout(
            "登录",
            None,
            "login",
            &content,
            flash.ok.as_deref(),
            flash.err.as_deref(),
        ),
    )
}

#[derive(Deserialize)]
struct LoginForm {
    email: String,
    password: String,
}

async fn login_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let label = user_agent_label(&headers, "Web Browser");
    match state
        .store
        .authenticate_with_meta(&form.email, &form.password, "web", &label)
    {
        Ok((user, token, _csrf, expires)) => {
            tracing::info!(email = %user.email, "web login succeeded");
            make_web_login_redirect_response(&state, &headers, &token, expires, "/home")
        }
        Err(ServerDbError::Disabled) => {
            tracing::warn!(email = %form.email, "web login rejected: account disabled");
            redirect_with_flash("/login", None, Some("该账号已被管理员禁用"))
        }
        Err(_) => {
            tracing::warn!(email = %form.email, "web login failed: invalid credentials");
            redirect_with_flash("/login", None, Some("邮箱或密码错误"))
        }
    }
}

async fn oidc_web_login(State(state): State<AppState>) -> Response {
    let rt = state.runtime_snapshot();
    let Some(mgr) = rt.oidc else {
        return redirect_with_flash("/login", None, Some("服务器尚未启用 OIDC 登录"));
    };
    match mgr.start_web_flow().await {
        Ok(auth_url) => {
            let mut resp = StatusCode::SEE_OTHER.into_response();
            if let Ok(val) = HeaderValue::from_str(&auth_url) {
                resp.headers_mut().insert(LOCATION, val);
            }
            resp
        }
        Err(e) => redirect_with_flash("/login", None, Some(&format!("无法发起 OIDC 登录：{e}"))),
    }
}

#[derive(Deserialize)]
struct CsrfOnlyForm {
    csrf: String,
}

async fn logout_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    if let Some(sess) = load_web_session(&state, &headers) {
        if !verify_csrf(&sess, &form.csrf) {
            return csrf_failed_response();
        }
        let _ = state.store.revoke_session(&sess.token);
    }
    let cookie = build_clear_cookie(is_https_request(&state, &headers));
    let mut resp = redirect_with_flash("/login", Some("已安全退出登录"), None);
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    resp
}

// ============================================================================
// Routes: Home
// ============================================================================

async fn home_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(flash): Query<FlashQuery>,
) -> Response {
    let Some(sess) = load_web_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let stats = match state.store.get_user_stats(&sess.user.id) {
        Ok(s) => s,
        Err(e) => {
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                render_layout(
                    "错误",
                    Some(&sess),
                    "home",
                    &esc(&e.to_string()),
                    None,
                    None,
                ),
            );
        }
    };

    let server_url = infer_server_url(&state, &headers);
    let quota_html = if stats.quota_bytes > 0 {
        let pct = ((stats.used_bytes as f64 / stats.quota_bytes as f64) * 100.0).clamp(0.0, 100.0);
        format!(
            r#"<div class="quota-row">
  <span>存储配额：<strong>{}</strong> / {}（{:.1}%）</span>
  <div class="progress"><div class="progress-bar{warn}" style="width:{pct:.1}%"></div></div>
</div>"#,
            fmt_bytes(stats.used_bytes as u64),
            fmt_bytes(stats.quota_bytes as u64),
            pct,
            warn = if pct >= 85.0 { " danger" } else { "" }
        )
    } else {
        format!(
            r#"<div class="quota-row"><span>已用存储：<strong>{}</strong>（无配额上限）</span></div>"#,
            fmt_bytes(stats.used_bytes as u64)
        )
    };

    let auth_badge = if sess.user.is_oidc {
        r#"<span class="badge badge-blue">Authentik / OIDC</span>"#
    } else {
        r#"<span class="badge badge-gray">本地管理员</span>"#
    };
    let e2ee_badge = if stats.e2ee_enabled {
        r#"<span class="badge badge-green">已开启 E2EE 端到端加密</span>"#
    } else {
        r#"<span class="badge badge-gray">未开启 E2EE（支持网页只读浏览）</span>"#
    };

    let content = format!(
        r#"<div class="page-head">
  <div>
    <h1>欢迎回来，{}</h1>
    <div class="badges">{auth_badge} {e2ee_badge}</div>
  </div>
  <div class="actions">
    <a class="btn btn-primary" href="/notes">浏览只读笔记</a>
    <a class="btn btn-secondary" href="/shares">管理公开分享</a>
  </div>
</div>

<div class="stats-grid">
  <div class="stat-card"><div class="stat-label">笔记</div><div class="stat-val">{}</div></div>
  <div class="stat-card"><div class="stat-label">笔记本</div><div class="stat-val">{}</div></div>
  <div class="stat-card"><div class="stat-label">标签</div><div class="stat-val">{}</div></div>
  <div class="stat-card"><div class="stat-label">附件 / 文件</div><div class="stat-val">{}</div></div>
  <div class="stat-card"><div class="stat-label">公开分享</div><div class="stat-val">{}</div></div>
  <div class="stat-card"><div class="stat-label">活跃设备会话</div><div class="stat-val">{}</div></div>
</div>

<div class="card">
  <h3>存储空间与同步状态</h3>
  {quota_html}
  <p class="muted">最近同步时间：<strong>{}</strong> · 服务端同步条目总数：{}</p>
</div>

<div class="card">
  <h3>客户端同步配置指引</h3>
  <p class="muted">在 JotLite 桌面端打开 <strong>工具 → 选项 → 同步</strong>，同步目标选择 <strong>JotLite 自建服务器</strong>，填写下方服务器地址并登录即可：</p>
  <div class="copy-box">
    <code id="srv-url">{}</code>
    <button type="button" class="btn btn-secondary btn-sm" onclick="copyText('srv-url', this)">复制地址</button>
  </div>
</div>"#,
        esc(&sess.user.email),
        stats.notes,
        stats.folders,
        stats.tags,
        stats.blob_count,
        stats.share_count,
        stats.active_sessions,
        stats
            .last_sync_at
            .map(|ms| fmt_ts(ms, state.timezone))
            .unwrap_or_else(|| "尚未同步".to_string()),
        stats.total_items,
        esc(&server_url),
    );

    html_response(
        StatusCode::OK,
        render_layout(
            "首页",
            Some(&sess),
            "home",
            &content,
            flash.ok.as_deref(),
            flash.err.as_deref(),
        ),
    )
}

// ============================================================================
// Routes: Read-Only Note Viewer (/notes, /notes/{id}, /notes/r/{res_id})
// ============================================================================

#[derive(Deserialize, Default)]
struct NotesQuery {
    folder: Option<String>,
    q: Option<String>,
}

async fn notes_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<NotesQuery>,
) -> Response {
    render_notes_shell(&state, &headers, q.folder.as_deref(), q.q.as_deref(), None)
}

async fn note_detail_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(note_id): Path<String>,
    Query(q): Query<NotesQuery>,
) -> Response {
    render_notes_shell(
        &state,
        &headers,
        q.folder.as_deref(),
        q.q.as_deref(),
        Some(&note_id),
    )
}

fn render_notes_shell(
    state: &AppState,
    headers: &HeaderMap,
    folder_filter: Option<&str>,
    query: Option<&str>,
    active_note_id: Option<&str>,
) -> Response {
    let Some(sess) = load_web_session(state, headers) else {
        return Redirect::to("/login").into_response();
    };
    let view = match state
        .store
        .list_user_notes_readonly(&sess.user.id, folder_filter, query)
    {
        Ok(v) => v,
        Err(e) => {
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                render_layout(
                    "只读笔记",
                    Some(&sess),
                    "notes",
                    &esc(&e.to_string()),
                    None,
                    None,
                ),
            );
        }
    };

    if view.encrypted {
        let content = r#"<div class="card empty-card">
  <h2>🔒 端到端加密（E2EE）已开启</h2>
  <p class="muted">你的笔记在客户端本地加密后再上传，服务端仅保存不可读的密文，因此无法在网页端直接解码显示。</p>
  <p class="muted">请使用 JotLite 桌面端或移动端解锁查看与编辑；如需在网页分享单篇笔记，可在客户端中使用「公开分享」功能。</p>
  <p><a class="btn btn-primary" href="/home">返回首页</a></p>
</div>"#;
        return html_response(
            StatusCode::OK,
            render_layout("只读笔记", Some(&sess), "notes", content, None, None),
        );
    }

    let selected_id = active_note_id
        .map(str::to_string)
        .or_else(|| view.notes.first().map(|n| n.id.clone()));

    let active_detail = selected_id
        .as_deref()
        .and_then(|raw| JotId::from_str(raw).ok())
        .and_then(|jid| {
            state
                .store
                .get_user_note_readonly(&sess.user.id, jid)
                .ok()
                .flatten()
        });

    let cur_folder = folder_filter.unwrap_or("");
    let cur_q = query.unwrap_or("");

    let mut folder_html = String::new();
    let _ = write!(
        folder_html,
        r#"<a class="side-link{}" href="/notes"><span>全部笔记</span><span class="pill">{}</span></a>"#,
        if cur_folder.is_empty() { " active" } else { "" },
        view.total_notes
    );
    for f in &view.folders {
        let active = if cur_folder == f.id { " active" } else { "" };
        let _ = write!(
            folder_html,
            r#"<a class="side-link{active}" href="/notes?folder={}"><span>{}</span><span class="pill">{}</span></a>"#,
            url_encode(&f.id),
            esc(&f.title),
            f.note_count
        );
    }

    let mut list_html = String::new();
    if view.notes.is_empty() {
        list_html.push_str(r#"<div class="muted pad">暂无匹配笔记</div>"#);
    } else {
        for n in &view.notes {
            let is_sel = selected_id.as_deref() == Some(n.id.as_str());
            let mut href = format!("/notes/{}", url_encode(&n.id));
            let mut qs = Vec::new();
            if !cur_folder.is_empty() {
                qs.push(format!("folder={}", url_encode(cur_folder)));
            }
            if !cur_q.is_empty() {
                qs.push(format!("q={}", url_encode(cur_q)));
            }
            if !qs.is_empty() {
                href.push('?');
                href.push_str(&qs.join("&"));
            }
            let prefix = if n.is_todo {
                if n.todo_completed {
                    "☑ "
                } else {
                    "☐ "
                }
            } else {
                ""
            };
            let title = if n.title.trim().is_empty() {
                "无标题"
            } else {
                n.title.as_str()
            };
            let _ = write!(
                list_html,
                r#"<a class="note-row{}" href="{href}"><div class="note-title">{prefix}{}</div><div class="note-meta">{}</div></a>"#,
                if is_sel { " active" } else { "" },
                esc(title),
                fmt_ts(n.updated_time, state.timezone)
            );
        }
    }

    let article_html = if let Some(detail) = active_detail {
        let (rendered, _math, _mermaid) = render_markdown_with_prefix("/notes/r", &detail.body_md);
        let title = if detail.title.trim().is_empty() {
            "无标题"
        } else {
            detail.title.as_str()
        };
        format!(
            r#"<div class="article-head">
  <div class="article-crumb">{} · 更新于 {}</div>
  <h2>{}</h2>
</div>
<article class="markdown-body">{rendered}</article>"#,
            esc(&detail.folder_title),
            fmt_ts(detail.updated_time, state.timezone),
            esc(title)
        )
    } else {
        r#"<div class="muted pad">从左侧选择一篇笔记以只读浏览。</div>"#.to_string()
    };

    let content = format!(
        r#"<div class="reader-layout">
  <aside class="reader-folders card">
    <div class="section-title">笔记本</div>
    {folder_html}
  </aside>
  <section class="reader-list card">
    <form method="get" action="/notes" class="search-form">
      {folder_hidden}
      <input type="search" name="q" value="{q_val}" placeholder="搜索笔记标题或正文…" />
      <button type="submit" class="btn btn-secondary btn-sm">搜索</button>
    </form>
    <div class="note-list-scroll">{list_html}</div>
  </section>
  <section class="reader-article card">
    {article_html}
  </section>
</div>"#,
        folder_hidden = if cur_folder.is_empty() {
            String::new()
        } else {
            format!(
                r#"<input type="hidden" name="folder" value="{}" />"#,
                esc(cur_folder)
            )
        },
        q_val = esc(cur_q),
    );

    html_response(
        StatusCode::OK,
        render_layout("只读笔记", Some(&sess), "notes", &content, None, None),
    )
}

async fn note_resource_blob(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Response {
    let Some(sess) = load_web_session(&state, &headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(res_id) = JotId::from_str(&raw_id) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match state.store.get_user_resource_blob(&sess.user.id, res_id) {
        Ok((_filename, mime, bytes)) => {
            let safe_mime = if (mime.starts_with("image/") && !mime.contains("svg"))
                || mime == "application/pdf"
            {
                mime
            } else {
                "application/octet-stream".to_string()
            };
            let mut resp = (StatusCode::OK, Bytes::from(bytes)).into_response();
            if let Ok(val) = HeaderValue::from_str(&safe_mime) {
                resp.headers_mut().insert(CONTENT_TYPE, val);
            }
            resp.headers_mut()
                .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            resp
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

// ============================================================================
// Routes: Public Shares (/shares)
// ============================================================================

async fn shares_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(flash): Query<FlashQuery>,
) -> Response {
    let Some(sess) = load_web_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let shares = state
        .store
        .list_shares(&sess.user.id, None)
        .unwrap_or_default();
    let base_url = infer_server_url(&state, &headers);

    let mut rows = String::new();
    if shares.is_empty() {
        rows.push_str(r#"<tr><td colspan="5" class="muted center">还没有公开分享的笔记。可在客户端右键笔记或点击分享图标创建。</td></tr>"#);
    } else {
        for (idx, s) in shares.iter().enumerate() {
            let full_url = format!("{}/s/{}", base_url.trim_end_matches('/'), s.share_id);
            let exp = s
                .expires_at
                .map(|ms| fmt_ts(ms, state.timezone))
                .unwrap_or_else(|| "永不过期".to_string());
            let _ = write!(
                rows,
                r#"<tr>
  <td><strong>{}</strong></td>
  <td><a id="sh-{idx}" href="/s/{}" target="_blank" rel="noopener">{}</a></td>
  <td>{}</td>
  <td>{exp}</td>
  <td class="nowrap">
    <button type="button" class="btn btn-secondary btn-sm" onclick="copyText('sh-{idx}', this)">复制链接</button>
    <form method="post" action="/shares/{}/revoke" class="inline" onsubmit="return confirm('确认撤销此公开分享链接？')">
      <input type="hidden" name="csrf" value="{}" />
      <button type="submit" class="btn btn-danger btn-sm">撤销</button>
    </form>
  </td>
</tr>"#,
                esc(&s.title),
                url_encode(&s.share_id),
                esc(&full_url),
                fmt_ts(s.updated, state.timezone),
                url_encode(&s.share_id),
                esc(&sess.csrf),
            );
        }
    }

    let content = format!(
        r#"<div class="page-head">
  <div><h1>公开分享管理</h1><p class="muted">查看、复制或随时撤销已发布的公开笔记页面。</p></div>
</div>
<div class="card table-wrap">
  <table>
    <thead><tr><th>笔记标题</th><th>公开链接</th><th>更新时间</th><th>过期时间</th><th>操作</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>"#
    );

    html_response(
        StatusCode::OK,
        render_layout(
            "公开分享",
            Some(&sess),
            "shares",
            &content,
            flash.ok.as_deref(),
            flash.err.as_deref(),
        ),
    )
}

async fn revoke_share_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(share_id): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(sess) = load_web_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if !verify_csrf(&sess, &form.csrf) {
        return csrf_failed_response();
    }
    match state.store.delete_share(&sess.user.id, &share_id) {
        Ok(_) => redirect_with_flash("/shares", Some("已撤销公开分享链接"), None),
        Err(e) => redirect_with_flash("/shares", None, Some(&e.to_string())),
    }
}

// ============================================================================
// Routes: Profile & Sessions (/profile)
// ============================================================================

async fn profile_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(flash): Query<FlashQuery>,
) -> Response {
    let Some(sess) = load_web_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let sessions = state
        .store
        .list_user_sessions(&sess.user.id, &sess.token)
        .unwrap_or_default();

    let pw_card = if sess.user.is_compose_managed_local_admin() {
        r#"<div class="card">
  <h3>本地兜底管理员（Compose 独占托管）</h3>
  <p class="muted">当前账号为 <code>docker-compose.yml</code> 托管的本地兜底管理员，密码与启用/禁用状态均仅通过 <code>JOT_ADMIN_PASSWORD</code> 与 <code>JOT_ADMIN_ENABLED</code> 控制，修改后重启容器即生效，网页端无法更改。</p>
</div>"#
            .to_string()
    } else if sess.user.has_local_password {
        format!(
            r#"<div class="card">
  <h3>修改本地密码</h3>
  <form method="post" action="/profile/password" class="stack max-w-sm">
    <input type="hidden" name="csrf" value="{}" />
    <label class="field"><span>当前密码</span><input type="password" name="current_password" required autocomplete="current-password" /></label>
    <label class="field"><span>新密码（至少 6 位）</span><input type="password" name="new_password" required minlength="6" autocomplete="new-password" /></label>
    <label class="field"><span>确认新密码</span><input type="password" name="confirm_password" required minlength="6" autocomplete="new-password" /></label>
    <div><button type="submit" class="btn btn-primary">更新密码</button></div>
  </form>
</div>"#,
            esc(&sess.csrf)
        )
    } else {
        r#"<div class="card">
  <h3>登录方式</h3>
  <p class="muted">当前账号由 <strong>Authentik / OIDC</strong> 统一托管，不支持也不需要设置本地密码，请前往你的 SSO 门户修改密码或双因素认证。</p>
</div>"#
            .to_string()
    };

    let mut sess_rows = String::new();
    for s in &sessions {
        let kind_badge = if s.kind == "web" {
            r#"<span class="badge badge-blue">浏览器</span>"#
        } else {
            r#"<span class="badge badge-green">同步客户端</span>"#
        };
        let label = if s.label.is_empty() {
            if s.kind == "web" {
                "Web Session"
            } else {
                "JotLite Client"
            }
        } else {
            s.label.as_str()
        };
        let action_html = if s.is_current {
            r#"<span class="badge badge-gray">当前设备</span>"#.to_string()
        } else {
            format!(
                r#"<form method="post" action="/profile/sessions/{}/revoke" class="inline">
  <input type="hidden" name="csrf" value="{}" />
  <button type="submit" class="btn btn-danger btn-sm">下线</button>
</form>"#,
                url_encode(&s.token_prefix),
                esc(&sess.csrf)
            )
        };
        let _ = write!(
            sess_rows,
            r#"<tr>
  <td>{kind_badge}</td>
  <td>{} <code class="muted">{}…</code></td>
  <td>{}</td>
  <td>{}</td>
  <td>{action_html}</td>
</tr>"#,
            esc(label),
            esc(&s.token_prefix),
            if s.last_used > 0 {
                fmt_ts(s.last_used, state.timezone)
            } else {
                "-".to_string()
            },
            fmt_ts(s.expires, state.timezone),
        );
    }

    let content = format!(
        r#"<div class="page-head">
  <div><h1>个人资料与设备会话</h1><p class="muted">账号：{} · 创建于 {}</p></div>
</div>
{pw_card}
<div class="card">
  <div class="card-head">
    <h3>已登录设备（{}）</h3>
    <form method="post" action="/profile/sessions/revoke-others" onsubmit="return confirm('确认将其他所有设备（含客户端和浏览器）强制下线？')">
      <input type="hidden" name="csrf" value="{}" />
      <button type="submit" class="btn btn-danger btn-sm">注销其他全部设备</button>
    </form>
  </div>
  <div class="table-wrap">
    <table>
      <thead><tr><th>类型</th><th>设备 / 会话</th><th>最近活跃</th><th>过期时间</th><th>操作</th></tr></thead>
      <tbody>{sess_rows}</tbody>
    </table>
  </div>
</div>"#,
        esc(&sess.user.email),
        fmt_ts(sess.user.created, state.timezone),
        sessions.len(),
        esc(&sess.csrf),
    );

    html_response(
        StatusCode::OK,
        render_layout(
            "个人与设备",
            Some(&sess),
            "profile",
            &content,
            flash.ok.as_deref(),
            flash.err.as_deref(),
        ),
    )
}

#[derive(Deserialize)]
struct ChangePasswordForm {
    csrf: String,
    current_password: String,
    new_password: String,
    confirm_password: String,
}

async fn change_password_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ChangePasswordForm>,
) -> Response {
    let Some(sess) = load_web_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if !verify_csrf(&sess, &form.csrf) {
        return csrf_failed_response();
    }
    if form.new_password != form.confirm_password {
        return redirect_with_flash("/profile", None, Some("两次输入的新密码不一致"));
    }
    match state.store.change_password_verified(
        &sess.user.id,
        &form.current_password,
        &form.new_password,
    ) {
        Ok(_) => redirect_with_flash("/profile", Some("密码已更新"), None),
        Err(e) => redirect_with_flash("/profile", None, Some(&e.to_string())),
    }
}

async fn revoke_session_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(prefix): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(sess) = load_web_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if !verify_csrf(&sess, &form.csrf) {
        return csrf_failed_response();
    }
    let _ = state
        .store
        .revoke_user_session_by_prefix(&sess.user.id, &prefix);
    redirect_with_flash("/profile", Some("已注销指定设备会话"), None)
}

async fn revoke_other_sessions_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(sess) = load_web_session(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    if !verify_csrf(&sess, &form.csrf) {
        return csrf_failed_response();
    }
    let count = state
        .store
        .revoke_other_sessions(&sess.user.id, &sess.token)
        .unwrap_or(0);
    redirect_with_flash(
        "/profile",
        Some(&format!("已下线其他 {count} 个设备会话")),
        None,
    )
}

// ============================================================================
// Routes: Admin Console (/admin, /admin/users, /admin/items, /admin/tasks)
// ============================================================================

fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<WebSession, Response> {
    let Some(sess) = load_web_session(state, headers) else {
        return Err(Redirect::to("/login").into_response());
    };
    if !sess.user.is_admin {
        return Err(forbidden_page(&sess, "此页面仅限管理员账号访问。"));
    }
    Ok(sess)
}

fn admin_tabs(active: &str) -> String {
    let items = [
        ("dashboard", "/admin", "系统总览"),
        ("users", "/admin/users", "用户管理"),
        ("settings", "/admin/settings", "系统与 OIDC 设置"),
        ("items", "/admin/items", "同步条目排障"),
        ("tasks", "/admin/tasks", "定时维护"),
    ];
    let mut out = String::from(r#"<div class="subtabs">"#);
    for (k, href, label) in items {
        let cls = if k == active {
            "subtab active"
        } else {
            "subtab"
        };
        let _ = write!(out, r#"<a class="{cls}" href="{href}">{label}</a>"#);
    }
    out.push_str("</div>");
    out
}

async fn admin_dashboard_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(flash): Query<FlashQuery>,
) -> Response {
    let sess = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let stats = match state.store.get_server_stats() {
        Ok(s) => s,
        Err(e) => {
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                render_layout(
                    "管理后台",
                    Some(&sess),
                    "admin",
                    &esc(&e.to_string()),
                    None,
                    None,
                ),
            );
        }
    };

    let rt = state.runtime_snapshot();
    let uptime_secs = ((now_ms() - state.started_at).max(0)) / 1000;
    let oidc_status = match &rt.oidc {
        Some(mgr) => format!(
            r#"<span class="badge badge-green">已启用</span> {} · <a href="/admin/settings">修改配置</a>"#,
            esc(&mgr.display_name())
        ),
        None => r#"<span class="badge badge-gray">未启用</span> · <a href="/admin/settings">前往配置 Authentik / OIDC</a>"#.to_string(),
    };
    let total_disk = (stats.items_bytes as u64)
        .saturating_add(stats.blobs_bytes as u64)
        .saturating_add(stats.db_file_bytes);

    let content = format!(
        r#"<div class="page-head"><div><h1>管理员控制台</h1><p class="muted">JotLite Server v{} · 已运行 {} · 当前时区 {}（{}）</p></div></div>
{}
<div class="stats-grid">
  <div class="stat-card"><div class="stat-label">总用户数</div><div class="stat-val">{}</div><div class="stat-sub">管理员 {} · OIDC {} · 已禁用 {}</div></div>
  <div class="stat-card"><div class="stat-label">活跃会话</div><div class="stat-val">{}</div></div>
  <div class="stat-card"><div class="stat-label">有效同步条目</div><div class="stat-val">{}</div><div class="stat-sub">{}</div></div>
  <div class="stat-card"><div class="stat-label">附件 Blob</div><div class="stat-val">{}</div><div class="stat-sub">{}</div></div>
  <div class="stat-card"><div class="stat-label">公开分享</div><div class="stat-val">{}</div></div>
  <div class="stat-card"><div class="stat-label">总存储占用</div><div class="stat-val">{}</div><div class="stat-sub">SQLite DB {}</div></div>
</div>
<div class="card">
  <h3>认证与安全状态</h3>
  <table class="kv-table">
    <tbody>
      <tr><th>OIDC 单点登录</th><td>{oidc_status}</td></tr>
      <tr><th>新 OIDC 用户默认配额</th><td>{}</td></tr>
      <tr><th>服务端时区（TZ）</th><td><code>{}</code>（当前时间：{}）</td></tr>
      <tr><th>本地管理员策略</th><td>本地兜底管理员仅由 <code>docker-compose.yml</code> 中的 <code>JOT_ADMIN_ENABLED</code> / <code>JOT_ADMIN_PASSWORD</code> 控制，任何网页管理员（含 Authentik 管理员）均不可修改或禁用。</td></tr>
    </tbody>
  </table>
</div>"#,
        env!("CARGO_PKG_VERSION"),
        fmt_duration(uptime_secs),
        esc(&state.timezone_label),
        fmt_ts(now_ms(), state.timezone),
        admin_tabs("dashboard"),
        stats.total_users,
        stats.admin_users,
        stats.oidc_users,
        stats.disabled_users,
        stats.active_sessions,
        stats.total_items,
        fmt_bytes(stats.items_bytes as u64),
        stats.total_blobs,
        fmt_bytes(stats.blobs_bytes as u64),
        stats.total_shares,
        fmt_bytes(total_disk),
        fmt_bytes(stats.db_file_bytes),
        if rt.default_quota_bytes > 0 {
            fmt_bytes(rt.default_quota_bytes as u64)
        } else {
            "无限制".to_string()
        },
        esc(&state.timezone_label),
        fmt_ts(now_ms(), state.timezone),
    );

    html_response(
        StatusCode::OK,
        render_layout(
            "管理后台",
            Some(&sess),
            "admin",
            &content,
            flash.ok.as_deref(),
            flash.err.as_deref(),
        ),
    )
}

#[derive(Deserialize, Default)]
struct AdminUsersQuery {
    q: Option<String>,
    ok: Option<String>,
    err: Option<String>,
}

async fn admin_users_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AdminUsersQuery>,
) -> Response {
    let sess = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let users = state
        .store
        .list_users_detailed(query.q.as_deref())
        .unwrap_or_default();

    let mut rows = String::new();
    for row in &users {
        let u = &row.user;
        let is_self = u.id == sess.user.id;
        let is_managed_local = u.is_compose_managed_local_admin();
        let source_badge = if u.is_oidc {
            r#"<span class="badge badge-blue">Authentik / OIDC</span>"#
        } else if is_managed_local {
            r#"<span class="badge badge-gray">本地兜底管理员</span>"#
        } else {
            r#"<span class="badge badge-gray">本地账号</span>"#
        };
        let status_badge = if u.is_disabled {
            r#"<span class="badge badge-red">已禁用</span>"#
        } else {
            r#"<span class="badge badge-green">正常</span>"#
        };
        let quota_mb = if u.quota_bytes > 0 {
            u.quota_bytes / (1024 * 1024)
        } else {
            0
        };
        let self_tag = if is_self {
            r#" <span class="badge badge-gray">当前登录</span>"#
        } else {
            ""
        };

        let (controls_cell, ops_cell) = if is_managed_local {
            (
                r#"<div class="muted small">由 <code>docker-compose.yml</code> 独占管理（<code>JOT_ADMIN_ENABLED</code> / <code>JOT_ADMIN_PASSWORD</code>），任何网页管理员均无法修改或禁用。</div>"#.to_string(),
                r#"<span class="badge badge-gray">Compose 托管</span>"#.to_string(),
            )
        } else {
            let reset_pw_html = if u.has_local_password {
                format!(
                    r#"<details class="inline-details"><summary>改密</summary>
<form method="post" action="/admin/users/{}/reset-password" class="mini-form">
  <input type="hidden" name="csrf" value="{}" />
  <input type="password" name="new_password" placeholder="新密码(>=6位)" required minlength="6" />
  <button type="submit" class="btn btn-secondary btn-sm">确定</button>
</form></details>"#,
                    url_encode(&u.id),
                    esc(&sess.csrf)
                )
            } else {
                String::new()
            };
            let delete_html = if is_self {
                String::new()
            } else {
                format!(
                    r#"<form method="post" action="/admin/users/{}/delete" class="inline" onsubmit="return confirm('确认永久删除用户 {} 及其全部同步数据？此操作不可撤销！')">
  <input type="hidden" name="csrf" value="{}" />
  <button type="submit" class="btn btn-danger btn-sm">删除</button>
</form>"#,
                    url_encode(&u.id),
                    esc(&u.email),
                    esc(&sess.csrf)
                )
            };
            let form_html = format!(
                r#"<form method="post" action="/admin/users/{}/update" class="user-edit-form">
      <input type="hidden" name="csrf" value="{}" />
      <label class="chk"><input type="checkbox" name="is_admin" value="1"{} /> 管理员</label>
      <label class="chk"><input type="checkbox" name="is_disabled" value="1"{} /> 禁用</label>
      <label class="quota-in">配额(MB)<input type="number" name="quota_mb" min="0" value="{quota_mb}" title="0 表示无限制" /></label>
      <button type="submit" class="btn btn-primary btn-sm">保存</button>
    </form>"#,
                url_encode(&u.id),
                esc(&sess.csrf),
                if u.is_admin { " checked" } else { "" },
                if u.is_disabled { " checked" } else { "" },
            );
            (form_html, format!("{reset_pw_html} {delete_html}"))
        };

        let _ = write!(
            rows,
            r#"<tr>
  <td>
    <div><strong>{}</strong>{self_tag}</div>
    <div class="badges">{source_badge} {status_badge}</div>
  </td>
  <td class="nowrap">
    <div>{}</div>
    <div class="muted small">{} 条目 · {} 附件 · {} 会话</div>
  </td>
  <td class="nowrap small muted">{}</td>
  <td>{controls_cell}</td>
  <td class="nowrap">{ops_cell}</td>
</tr>"#,
            esc(&u.email),
            fmt_bytes(row.used_bytes as u64),
            row.item_count,
            row.blob_count,
            row.active_sessions,
            row.last_sync_at
                .map(|ms| fmt_ts(ms, state.timezone))
                .unwrap_or_else(|| "从未".to_string()),
        );
    }

    let content = format!(
        r#"<div class="page-head"><div><h1>用户管理</h1><p class="muted">Authentik / OIDC 账号登录后会自动出现在此处，可在此授予管理员权限、设置存储配额或禁用；本地兜底管理员仅受 <code>docker-compose.yml</code> 控制。</p></div></div>
{}
<div class="card">
  <form method="get" action="/admin/users" class="search-form">
    <input type="search" name="q" value="{}" placeholder="按邮箱或用户 ID 搜索…" />
    <button type="submit" class="btn btn-secondary btn-sm">搜索</button>
    {}
  </form>
  <div class="table-wrap">
    <table>
      <thead><tr><th>用户</th><th>存储与活跃度</th><th>最后同步</th><th>权限 / 状态 / 配额（0=不限）</th><th>操作</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
</div>"#,
        admin_tabs("users"),
        esc(query.q.as_deref().unwrap_or("")),
        if query.q.as_deref().unwrap_or("").is_empty() {
            ""
        } else {
            r#"<a class="btn btn-secondary btn-sm" href="/admin/users">重置</a>"#
        }
    );

    html_response(
        StatusCode::OK,
        render_layout(
            "用户管理",
            Some(&sess),
            "admin",
            &content,
            query.ok.as_deref(),
            query.err.as_deref(),
        ),
    )
}

#[derive(Deserialize)]
struct AdminUpdateUserForm {
    csrf: String,
    #[serde(default)]
    is_admin: Option<String>,
    #[serde(default)]
    is_disabled: Option<String>,
    #[serde(default)]
    quota_mb: i64,
}

async fn admin_update_user_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(target_id): Path<String>,
    Form(form): Form<AdminUpdateUserForm>,
) -> Response {
    let sess = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !verify_csrf(&sess, &form.csrf) {
        return csrf_failed_response();
    }
    let is_admin = form.is_admin.as_deref() == Some("1");
    let is_disabled = form.is_disabled.as_deref() == Some("1");
    let quota_bytes = form.quota_mb.max(0).saturating_mul(1024 * 1024);
    match state.store.admin_update_user(
        &sess.user.id,
        &target_id,
        is_admin,
        is_disabled,
        quota_bytes,
    ) {
        Ok(_) => redirect_with_flash("/admin/users", Some("用户配置已更新"), None),
        Err(e) => redirect_with_flash("/admin/users", None, Some(&e.to_string())),
    }
}

#[derive(Deserialize)]
struct AdminResetPwForm {
    csrf: String,
    new_password: String,
}

async fn admin_reset_password_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(target_id): Path<String>,
    Form(form): Form<AdminResetPwForm>,
) -> Response {
    let sess = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !verify_csrf(&sess, &form.csrf) {
        return csrf_failed_response();
    }
    match state
        .store
        .admin_reset_local_password(&target_id, &form.new_password)
    {
        Ok(_) => redirect_with_flash("/admin/users", Some("已重置本地账号密码"), None),
        Err(e) => redirect_with_flash("/admin/users", None, Some(&e.to_string())),
    }
}

async fn admin_delete_user_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(target_id): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let sess = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !verify_csrf(&sess, &form.csrf) {
        return csrf_failed_response();
    }
    match state.store.admin_delete_user(&sess.user.id, &target_id) {
        Ok(_) => redirect_with_flash("/admin/users", Some("已删除用户及其所有同步数据"), None),
        Err(e) => redirect_with_flash("/admin/users", None, Some(&e.to_string())),
    }
}

#[derive(Deserialize, Default)]
struct AdminItemsQuery {
    user_id: Option<String>,
    item_type: Option<String>,
    page: Option<usize>,
}

async fn admin_items_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AdminItemsQuery>,
) -> Response {
    let sess = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let type_filter = q
        .item_type
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u8>().ok());
    let page = q.page.unwrap_or(1).max(1);
    let per_page = 50;
    let users = state.store.list_users().unwrap_or_default();
    let result =
        match state
            .store
            .list_items_paginated(q.user_id.as_deref(), type_filter, page, per_page)
        {
            Ok(r) => r,
            Err(e) => {
                return html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    render_layout(
                        "同步条目排障",
                        Some(&sess),
                        "admin",
                        &esc(&e.to_string()),
                        None,
                        None,
                    ),
                );
            }
        };

    let cur_uid = q.user_id.as_deref().unwrap_or("");
    let mut user_opts = String::from(r#"<option value="">全部用户</option>"#);
    for u in &users {
        let sel = if cur_uid == u.id { " selected" } else { "" };
        let _ = write!(
            user_opts,
            r#"<option value="{}"{sel}>{}</option>"#,
            esc(&u.id),
            esc(&u.email)
        );
    }

    let types = [
        (ItemType::Note.as_u8(), "笔记 (1)"),
        (ItemType::Folder.as_u8(), "笔记本 (2)"),
        (ItemType::Resource.as_u8(), "附件元数据 (4)"),
        (ItemType::Tag.as_u8(), "标签 (5)"),
        (ItemType::NoteTag.as_u8(), "笔记标签关联 (6)"),
        (ItemType::MasterKey.as_u8(), "E2EE 主密钥 (9)"),
        (ItemType::Revision.as_u8(), "历史版本 (13)"),
    ];
    let mut type_opts = String::from(r#"<option value="">全部类型</option>"#);
    for (code, label) in types {
        let sel = if type_filter == Some(code) {
            " selected"
        } else {
            ""
        };
        let _ = write!(type_opts, r#"<option value="{code}"{sel}>{label}</option>"#);
    }

    let mut rows = String::new();
    if result.rows.is_empty() {
        rows.push_str(r#"<tr><td colspan="6" class="muted center">无同步条目记录</td></tr>"#);
    } else {
        for r in &result.rows {
            let status = if r.deleted {
                r#"<span class="badge badge-red">已删</span>"#
            } else {
                r#"<span class="badge badge-green">有效</span>"#
            };
            let _ = write!(
                rows,
                r#"<tr>
  <td>{}</td>
  <td><code>{}</code></td>
  <td>{}</td>
  <td>r{}</td>
  <td>{}</td>
  <td class="nowrap">{} · {status}</td>
</tr>"#,
                esc(&r.user_email),
                esc(&r.id),
                item_type_label(r.item_type),
                r.rev,
                fmt_bytes(r.size as u64),
                fmt_ts(r.updated, state.timezone),
            );
        }
    }

    let total_pages = ((result.total as usize).saturating_add(per_page - 1) / per_page).max(1);
    let make_page_href = |p: usize| {
        format!(
            "/admin/items?user_id={}&item_type={}&page={p}",
            url_encode(cur_uid),
            url_encode(q.item_type.as_deref().unwrap_or(""))
        )
    };
    let pager = format!(
        r#"<div class="pager">
  <span class="muted">共 {} 条 · 第 {} / {} 页</span>
  <div class="actions">
    {}
    {}
  </div>
</div>"#,
        result.total,
        result.page,
        total_pages,
        if result.page > 1 {
            format!(
                r#"<a class="btn btn-secondary btn-sm" href="{}">上一页</a>"#,
                make_page_href(result.page - 1)
            )
        } else {
            String::new()
        },
        if result.page < total_pages {
            format!(
                r#"<a class="btn btn-secondary btn-sm" href="{}">下一页</a>"#,
                make_page_href(result.page + 1)
            )
        } else {
            String::new()
        }
    );

    let content = format!(
        r#"<div class="page-head"><div><h1>同步条目排障</h1><p class="muted">仅展示同步元数据（ID、类型、版本、大小、时间戳），不解密用户端到端加密内容。</p></div></div>
{}
<div class="card">
  <form method="get" action="/admin/items" class="search-form">
    <select name="user_id">{user_opts}</select>
    <select name="item_type">{type_opts}</select>
    <button type="submit" class="btn btn-secondary btn-sm">筛选</button>
    <a class="btn btn-secondary btn-sm" href="/admin/items">重置</a>
  </form>
  <div class="table-wrap">
    <table>
      <thead><tr><th>用户</th><th>条目 ID</th><th>类型</th><th>版本</th><th>大小</th><th>更新时间 / 状态</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
  {pager}
</div>"#,
        admin_tabs("items")
    );

    html_response(
        StatusCode::OK,
        render_layout("同步条目排障", Some(&sess), "admin", &content, None, None),
    )
}

// ============================================================================
// Routes: Admin System & OIDC Settings (/admin/settings)
// ============================================================================

async fn admin_settings_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(flash): Query<FlashQuery>,
) -> Response {
    let sess = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let rt = state.runtime_snapshot();
    let s = &rt.settings;
    let detected_base = infer_server_url(&state, &headers);
    let callback_base = if s.oidc_public_base_url.trim().is_empty() {
        detected_base.clone()
    } else {
        s.oidc_public_base_url
            .trim()
            .trim_end_matches('/')
            .to_string()
    };
    let callback_uri = format!("{callback_base}/api/auth/oidc/callback");
    let has_secret = s
        .oidc_client_secret
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty());
    let secret_placeholder = if has_secret {
        "已保存 Client Secret（留空保持不变）"
    } else {
        "可选（Authentik Confidential Client 填写；Public Client 可留空）"
    };
    let clear_secret_html = if has_secret {
        r#"<label class="chk"><input type="checkbox" name="clear_client_secret" value="1" /> 清空当前已保存的 Client Secret</label>"#
    } else {
        ""
    };

    let content = format!(
        r#"<div class="page-head"><div><h1>系统与 OIDC 设置</h1><p class="muted">在此直接配置 Authentik / OIDC 单点登录与默认配额，保存后立即热生效，无需重启容器或修改 <code>docker-compose.yml</code>。</p></div></div>
{}
<div class="card">
  <h3>Authentik 回调地址（Redirect URI）</h3>
  <p class="muted small">在 Authentik 创建 OAuth2/OpenID Provider 时，请将下方回调地址填入 <strong>Redirect URIs / Origins</strong>：</p>
  <div class="copy-box">
    <code id="oidc-cb">{}</code>
    <button type="button" class="btn btn-secondary btn-sm" onclick="copyText('oidc-cb', this)">复制回调地址</button>
  </div>
</div>

<form method="post" action="/admin/settings/save" class="card stack">
  <input type="hidden" name="csrf" value="{}" />
  <h3>OIDC / Authentik 单点登录</h3>
  <label class="chk">
    <input type="checkbox" name="oidc_enabled" value="1"{} />
    <strong>启用 OIDC / Authentik 单点登录</strong>
  </label>

  <div class="form-grid">
    <label class="field">
      <span>Issuer URL（以 <code>/</code> 结尾或不结尾均可）</span>
      <input type="text" name="oidc_issuer" value="{}" placeholder="https://auth.example.com/application/o/jotlite/" />
    </label>
    <label class="field">
      <span>对外访问地址（Public Base URL）</span>
      <input type="text" name="oidc_public_base_url" value="{}" placeholder="{}" />
    </label>
    <label class="field">
      <span>Client ID</span>
      <input type="text" name="oidc_client_id" value="{}" placeholder="your-authentik-client-id" />
    </label>
    <label class="field">
      <span>Client Secret</span>
      <input type="password" name="oidc_client_secret" value="" autocomplete="new-password" placeholder="{secret_placeholder}" />
      {clear_secret_html}
    </label>
    <label class="field">
      <span>登录按钮名称</span>
      <input type="text" name="oidc_display_name" value="{}" placeholder="Authentik SSO" />
    </label>
    <label class="field">
      <span>Scopes</span>
      <input type="text" name="oidc_scopes" value="{}" placeholder="openid email profile" />
    </label>
  </div>

  <label class="chk">
    <input type="checkbox" name="oidc_auto_provision" value="1"{} />
    首次 OIDC 登录自动创建用户账号（推荐开启）
  </label>

  <hr class="sep" />
  <h3>新用户默认存储配额</h3>
  <label class="field max-w-sm">
    <span>新自动创建用户的默认存储配额（MB，填 <code>0</code> 表示不限制）</span>
    <input type="number" name="default_quota_mb" min="0" value="{}" />
  </label>

  <div class="actions">
    <button type="submit" class="btn btn-primary">保存设置（立即生效）</button>
    <button type="submit" formaction="/admin/settings/test-oidc" class="btn btn-secondary">测试 OIDC 连通性</button>
  </div>
</form>"#,
        admin_tabs("settings"),
        esc(&callback_uri),
        esc(&sess.csrf),
        if s.oidc_enabled { " checked" } else { "" },
        esc(&s.oidc_issuer),
        esc(&s.oidc_public_base_url),
        esc(&detected_base),
        esc(&s.oidc_client_id),
        esc(&s.oidc_display_name),
        esc(&s.oidc_scopes),
        if s.oidc_auto_provision {
            " checked"
        } else {
            ""
        },
        s.default_quota_mb,
    );

    html_response(
        StatusCode::OK,
        render_layout(
            "系统与 OIDC 设置",
            Some(&sess),
            "admin",
            &content,
            flash.ok.as_deref(),
            flash.err.as_deref(),
        ),
    )
}

#[derive(Deserialize)]
struct AdminSettingsForm {
    csrf: String,
    #[serde(default)]
    oidc_enabled: Option<String>,
    #[serde(default)]
    oidc_issuer: String,
    #[serde(default)]
    oidc_client_id: String,
    #[serde(default)]
    oidc_client_secret: String,
    #[serde(default)]
    clear_client_secret: Option<String>,
    #[serde(default)]
    oidc_public_base_url: String,
    #[serde(default)]
    oidc_display_name: String,
    #[serde(default)]
    oidc_scopes: String,
    #[serde(default)]
    oidc_auto_provision: Option<String>,
    #[serde(default)]
    default_quota_mb: u64,
}

async fn admin_settings_save_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AdminSettingsForm>,
) -> Response {
    let sess = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !verify_csrf(&sess, &form.csrf) {
        return csrf_failed_response();
    }

    let current = state.runtime_snapshot().settings;
    let oidc_enabled = form.oidc_enabled.as_deref() == Some("1");
    let issuer = form.oidc_issuer.trim().to_string();
    let client_id = form.oidc_client_id.trim().to_string();
    let public_base_url = form
        .oidc_public_base_url
        .trim()
        .trim_end_matches('/')
        .to_string();

    if oidc_enabled && (issuer.is_empty() || client_id.is_empty() || public_base_url.is_empty()) {
        return redirect_with_flash(
            "/admin/settings",
            None,
            Some("启用 OIDC 时，Issuer URL、Client ID 和对外访问地址（Public Base URL）均为必填项"),
        );
    }

    let client_secret = if form.clear_client_secret.as_deref() == Some("1") {
        None
    } else if !form.oidc_client_secret.trim().is_empty() {
        Some(form.oidc_client_secret.trim().to_string())
    } else {
        current.oidc_client_secret.clone()
    };

    let next = RuntimeServerSettings {
        oidc_enabled,
        oidc_issuer: issuer,
        oidc_client_id: client_id,
        oidc_client_secret: client_secret,
        oidc_public_base_url: public_base_url,
        oidc_display_name: if form.oidc_display_name.trim().is_empty() {
            "Authentik SSO".to_string()
        } else {
            form.oidc_display_name.trim().to_string()
        },
        oidc_scopes: if form.oidc_scopes.trim().is_empty() {
            "openid email profile".to_string()
        } else {
            form.oidc_scopes.trim().to_string()
        },
        oidc_auto_provision: form.oidc_auto_provision.as_deref() == Some("1"),
        default_quota_mb: form.default_quota_mb,
    };

    if let Err(e) = state.store.save_runtime_settings(&next) {
        return redirect_with_flash("/admin/settings", None, Some(&e.to_string()));
    }
    state.reload_runtime_settings(next);
    tracing::info!(
        oidc_enabled,
        "admin updated runtime settings (hot-reloaded)"
    );
    redirect_with_flash("/admin/settings", Some("设置已保存并立即生效"), None)
}

async fn admin_settings_test_oidc_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AdminSettingsForm>,
) -> Response {
    let sess = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !verify_csrf(&sess, &form.csrf) {
        return csrf_failed_response();
    }
    let issuer = form.oidc_issuer.trim().to_string();
    if issuer.is_empty() {
        return redirect_with_flash(
            "/admin/settings",
            None,
            Some("请先填写 Issuer URL 再测试连通性"),
        );
    }
    let probe = OidcManager::new(OidcConfig {
        issuer,
        client_id: form.oidc_client_id.trim().to_string(),
        client_secret: None,
        public_base_url: form.oidc_public_base_url.trim().to_string(),
        display_name: form.oidc_display_name.trim().to_string(),
        scopes: form.oidc_scopes.trim().to_string(),
        auto_provision: true,
    });
    match probe.test_discovery().await {
        Ok((auth_ep, token_ep)) => redirect_with_flash(
            "/admin/settings",
            Some(&format!(
                "OIDC 连通性正常！已发现授权端点 {auth_ep} 与令牌端点 {token_ep}"
            )),
            None,
        ),
        Err(e) => redirect_with_flash(
            "/admin/settings",
            None,
            Some(&format!("OIDC 连通性测试失败：{e}")),
        ),
    }
}

async fn admin_tasks_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(flash): Query<FlashQuery>,
) -> Response {
    let sess = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };

    let task_meta = [
        (
            "prune_sessions",
            "清理过期会话",
            "删除已超过有效期的客户端与浏览器登录会话记录（极轻量 SQL 索引删除，推荐每 1 天运行）。",
            "立即清理",
        ),
        (
            "prune_shares",
            "清理过期公开分享",
            "移除已过期的公开分享页面记录及其附带静态资源副本（极轻量，推荐每 1 天运行）。",
            "立即清理",
        ),
        (
            "gc_orphans",
            "回收孤立附件与条目文件",
            "扫描磁盘 blobs 目录中不再被数据库引用的残留文件并释放空间（涉及磁盘遍历，推荐每 7 天运行）。",
            "扫描并回收",
        ),
        (
            "vacuum_db",
            "压缩 SQLite 数据库（WAL Checkpoint + VACUUM）",
            "合并 WAL 日志并整理数据库碎片、缩小 jot-server.db 体积（会短暂写锁数据库，推荐每 30 天运行）。",
            "执行压缩",
        ),
    ];

    let rows = state.store.list_tasks().unwrap_or_default();
    let interval_choices = [
        (24i64, "每 1 天 (24h)"),
        (72, "每 3 天 (72h)"),
        (168, "每 7 天 (168h)"),
        (336, "每 14 天 (336h)"),
        (720, "每 30 天 (720h)"),
    ];

    let mut cards = String::new();
    for (key, title, desc, btn) in task_meta {
        let sched = rows.iter().find(|r| r.task_key == key);
        let enabled = sched.map(|s| s.enabled).unwrap_or(true);
        let interval_hours = sched.map(|s| s.interval_hours).unwrap_or(24);
        let last_run_str = sched
            .and_then(|s| s.last_run_at)
            .map(|ms| fmt_ts(ms, state.timezone))
            .unwrap_or_else(|| "尚未运行".to_string());
        let status_badge = match sched.map(|s| s.last_status.as_str()).unwrap_or("") {
            "ok" => r#"<span class="badge badge-green">上次成功</span>"#,
            "err" => r#"<span class="badge badge-red">上次失败</span>"#,
            _ => r#"<span class="badge badge-gray">待首次运行</span>"#,
        };
        let last_summary = sched
            .map(|s| s.last_summary.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| format!(" · {}", esc(s)))
            .unwrap_or_default();

        let mut opts = String::new();
        let mut matched = false;
        for (h, label) in interval_choices {
            let sel = if interval_hours == h {
                matched = true;
                " selected"
            } else {
                ""
            };
            let _ = write!(opts, r#"<option value="{h}"{sel}>{label}</option>"#);
        }
        if !matched {
            let _ = write!(
                opts,
                r#"<option value="{interval_hours}" selected>自定义 ({interval_hours}h)</option>"#
            );
        }

        let _ = write!(
            cards,
            r#"<div class="card task-card-v2">
  <div class="task-info">
    <div class="task-head">
      <h3>{title}</h3>
      {status_badge}
    </div>
    <p class="muted">{desc}</p>
    <div class="small muted task-meta">上次运行：<strong>{last_run_str}</strong>{last_summary}</div>
  </div>
  <div class="task-controls">
    <form method="post" action="/admin/tasks/schedule" class="user-edit-form">
      <input type="hidden" name="csrf" value="{csrf}" />
      <input type="hidden" name="task" value="{key}" />
      <label class="chk"><input type="checkbox" name="enabled" value="1"{checked} /> 自动定时</label>
      <select name="interval_hours" aria-label="运行周期">{opts}</select>
      <button type="submit" class="btn btn-secondary btn-sm">保存计划</button>
    </form>
    <form method="post" action="/admin/tasks/run">
      <input type="hidden" name="csrf" value="{csrf}" />
      <input type="hidden" name="task" value="{key}" />
      <button type="submit" class="btn btn-primary btn-sm">{btn}</button>
    </form>
  </div>
</div>"#,
            csrf = esc(&sess.csrf),
            checked = if enabled { " checked" } else { "" },
        );
    }

    let content = format!(
        r#"<div class="page-head"><div><h1>定时维护与清理</h1><p class="muted">后台调度器每 10 分钟检查一次到期任务（当前时区：<code>{}</code>）；你也可以随时调整频率、开关自动运行或手动立即执行。</p></div></div>
{}
<div class="stack">{cards}</div>"#,
        esc(&state.timezone_label),
        admin_tabs("tasks")
    );

    html_response(
        StatusCode::OK,
        render_layout(
            "定时维护",
            Some(&sess),
            "admin",
            &content,
            flash.ok.as_deref(),
            flash.err.as_deref(),
        ),
    )
}

#[derive(Deserialize)]
struct ScheduleTaskForm {
    csrf: String,
    task: String,
    #[serde(default)]
    enabled: Option<String>,
    interval_hours: i64,
}

async fn admin_task_schedule_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ScheduleTaskForm>,
) -> Response {
    let sess = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !verify_csrf(&sess, &form.csrf) {
        return csrf_failed_response();
    }
    let enabled = form.enabled.as_deref() == Some("1");
    match state
        .store
        .update_task_schedule(&form.task, enabled, form.interval_hours)
    {
        Ok(()) => redirect_with_flash("/admin/tasks", Some("定时任务计划已更新"), None),
        Err(e) => redirect_with_flash("/admin/tasks", None, Some(&e.to_string())),
    }
}

#[derive(Deserialize)]
struct RunTaskForm {
    csrf: String,
    task: String,
}

async fn admin_run_task_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RunTaskForm>,
) -> Response {
    let sess = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !verify_csrf(&sess, &form.csrf) {
        return csrf_failed_response();
    }
    match state.store.run_task_and_record(&form.task) {
        Ok(summary) => redirect_with_flash("/admin/tasks", Some(&summary), None),
        Err(e) => redirect_with_flash("/admin/tasks", None, Some(&e.to_string())),
    }
}

// ============================================================================
// HTML Layout, CSS & Formatting Helpers
// ============================================================================

fn render_layout(
    title: &str,
    sess: Option<&WebSession>,
    active_nav: &str,
    body_html: &str,
    ok_msg: Option<&str>,
    err_msg: Option<&str>,
) -> String {
    let nav_html = if let Some(s) = sess {
        let admin_link = if s.user.is_admin {
            format!(
                r#"<a class="nav-link{}" href="/admin">管理后台</a>"#,
                if active_nav == "admin" { " active" } else { "" }
            )
        } else {
            String::new()
        };
        format!(
            r#"<header class="topbar">
  <div class="topbar-inner">
    <a class="brand" href="/home"><span class="brand-dot">J</span> JotLite Server</a>
    <nav class="nav">
      <a class="nav-link{h}" href="/home">首页</a>
      <a class="nav-link{n}" href="/notes">只读笔记</a>
      <a class="nav-link{sh}" href="/shares">公开分享</a>
      <a class="nav-link{p}" href="/profile">个人与设备</a>
      {admin_link}
    </nav>
    <div class="nav-end">
      <span class="nav-user">{email}</span>
      <form method="post" action="/logout" class="inline">
        <input type="hidden" name="csrf" value="{csrf}" />
        <button type="submit" class="btn btn-ghost btn-sm">退出</button>
      </form>
    </div>
  </div>
</header>"#,
            h = if active_nav == "home" { " active" } else { "" },
            n = if active_nav == "notes" { " active" } else { "" },
            sh = if active_nav == "shares" {
                " active"
            } else {
                ""
            },
            p = if active_nav == "profile" {
                " active"
            } else {
                ""
            },
            email = esc(&s.user.email),
            csrf = esc(&s.csrf),
        )
    } else {
        String::new()
    };

    let mut flash_html = String::new();
    if let Some(msg) = ok_msg.filter(|m| !m.is_empty()) {
        let _ = write!(
            flash_html,
            r#"<div class="alert alert-ok">{}</div>"#,
            esc(msg)
        );
    }
    if let Some(msg) = err_msg.filter(|m| !m.is_empty()) {
        let _ = write!(
            flash_html,
            r#"<div class="alert alert-err">{}</div>"#,
            esc(msg)
        );
    }

    format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{title} · JotLite Server</title>
<style>{WEB_CSS}</style>
</head>
<body>
{nav_html}
<main class="container">
{flash_html}
{body_html}
</main>
<script>
function copyText(id, btn) {{
  var el = document.getElementById(id);
  if (!el) return;
  var txt = el.innerText || el.textContent || "";
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(txt).then(function() {{
      var old = btn.textContent; btn.textContent = "已复制";
      setTimeout(function() {{ btn.textContent = old; }}, 1500);
    }});
  }}
}}
</script>
</body>
</html>"#,
        title = esc(title),
    )
}

fn infer_server_url(state: &AppState, headers: &HeaderMap) -> String {
    let rt = state.runtime_snapshot();
    if !rt.public_base_url.is_empty() {
        return rt.public_base_url;
    }
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("http");
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get("host"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost:22300");
    format!("{proto}://{host}")
}

fn item_type_label(code: u8) -> &'static str {
    match code {
        1 => "笔记",
        2 => "笔记本",
        4 => "附件元数据",
        5 => "标签",
        6 => "笔记标签",
        9 => "E2EE 主密钥",
        13 => "历史版本",
        _ => "其他",
    }
}

fn fmt_bytes(bytes: u64) -> String {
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

fn fmt_ts(ms: i64, tz: Tz) -> String {
    Utc.timestamp_millis_opt(ms)
        .single()
        .map(|dt| dt.with_timezone(&tz).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "-".to_string())
}

fn fmt_duration(secs: i64) -> String {
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    if d > 0 {
        format!("{d} 天 {h} 小时")
    } else if h > 0 {
        format!("{h} 小时 {m} 分钟")
    } else {
        format!("{m} 分钟")
    }
}

fn esc(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

const WEB_CSS: &str = r#"
:root {
  --bg: #f4f5f7; --card: #ffffff; --fg: #1f2430; --muted: #647084;
  --border: #e2e6ec; --accent: #2d5be5; --accent-h: #224bc6;
  --nav-bg: #262b34; --nav-fg: #eef1f6; --danger: #d93025; --ok-bg: #e7f6ec; --ok-fg: #166534;
  --err-bg: #fdecec; --err-fg: #b91c1c; --code-bg: #f1f3f6;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #16191e; --card: #1f232b; --fg: #e5e8ef; --muted: #9aa3b2;
    --border: #313744; --accent: #4c7bf4; --accent-h: #3b6be6;
    --nav-bg: #12151a; --nav-fg: #e5e8ef; --danger: #f06464; --ok-bg: #163222; --ok-fg: #86efac;
    --err-bg: #3b191c; --err-fg: #fca5a5; --code-bg: #282d37;
  }
}
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", Roboto, sans-serif; font-size: 14px; line-height: 1.55; background: var(--bg); color: var(--fg); }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.topbar { background: var(--nav-bg); color: var(--nav-fg); border-bottom: 1px solid rgba(255,255,255,0.08); }
.topbar-inner { max-width: 1240px; margin: 0 auto; padding: 0 18px; min-height: 52px; display: flex; align-items: center; gap: 16px; flex-wrap: wrap; }
.brand { display: flex; align-items: center; gap: 8px; color: #fff; font-weight: 700; font-size: 15px; text-decoration: none; }
.brand-dot, .brand-badge { display: inline-flex; align-items: center; justify-content: center; width: 26px; height: 26px; border-radius: 6px; background: var(--accent); color: #fff; font-weight: 700; }
.brand-badge { width: 40px; height: 40px; font-size: 20px; border-radius: 10px; }
.nav { display: flex; gap: 4px; flex: 1; flex-wrap: wrap; }
.nav-link { color: rgba(255,255,255,0.78); padding: 6px 11px; border-radius: 6px; font-size: 13.5px; text-decoration: none; }
.nav-link:hover { background: rgba(255,255,255,0.08); color: #fff; text-decoration: none; }
.nav-link.active { background: rgba(255,255,255,0.16); color: #fff; font-weight: 600; }
.nav-end { display: flex; align-items: center; gap: 10px; }
.nav-user { font-size: 12.5px; color: rgba(255,255,255,0.72); }
.container { max-width: 1240px; margin: 22px auto 40px; padding: 0 18px; }
.page-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 14px; margin-bottom: 16px; flex-wrap: wrap; }
.page-head h1 { margin: 0 0 4px; font-size: 22px; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; margin-bottom: 16px; }
.card h2, .card h3 { margin: 0 0 12px; font-size: 16px; }
.card-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 12px; flex-wrap: wrap; }
.card-head h3 { margin: 0; }
.muted { color: var(--muted); }
.small { font-size: 12px; }
.center { text-align: center; }
.pad { padding: 14px; }
.nowrap { white-space: nowrap; }
.inline { display: inline; }
.stack { display: flex; flex-direction: column; gap: 12px; }
.max-w-sm { max-width: 380px; }
.actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
.stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 16px; }
.stat-card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
.stat-label { font-size: 12.5px; color: var(--muted); }
.stat-val { font-size: 24px; font-weight: 700; margin-top: 4px; }
.stat-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
.btn { display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 7px 14px; border-radius: 6px; border: 1px solid transparent; font-size: 13.5px; font-weight: 500; cursor: pointer; text-decoration: none; }
.btn:hover { text-decoration: none; }
.btn-sm { padding: 4px 10px; font-size: 12.5px; }
.btn-block { width: 100%; }
.btn-primary { background: var(--accent); color: #fff; }
.btn-primary:hover { background: var(--accent-h); }
.btn-secondary { background: transparent; color: var(--fg); border-color: var(--border); }
.btn-secondary:hover { background: var(--code-bg); }
.btn-danger { background: transparent; color: var(--danger); border-color: var(--danger); }
.btn-danger:hover { background: var(--danger); color: #fff; }
.btn-ghost { background: rgba(255,255,255,0.1); color: #fff; }
.btn-ghost:hover { background: rgba(255,255,255,0.2); }
.field { display: flex; flex-direction: column; gap: 5px; font-size: 13px; }
input[type=text], input[type=email], input[type=password], input[type=search], input[type=number], select {
  padding: 7px 10px; border: 1px solid var(--border); border-radius: 6px; background: var(--card); color: var(--fg); font-size: 13.5px;
}
.alert { padding: 10px 14px; border-radius: 8px; margin-bottom: 14px; font-size: 13.5px; }
.alert-ok { background: var(--ok-bg); color: var(--ok-fg); }
.alert-err { background: var(--err-bg); color: var(--err-fg); }
.badges { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 4px; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11.5px; font-weight: 500; }
.badge-blue { background: rgba(45,91,229,0.14); color: var(--accent); }
.badge-green { background: var(--ok-bg); color: var(--ok-fg); }
.badge-red { background: var(--err-bg); color: var(--err-fg); }
.badge-gray { background: var(--code-bg); color: var(--muted); }
.progress { height: 8px; border-radius: 999px; background: var(--code-bg); overflow: hidden; margin-top: 6px; }
.progress-bar { height: 100%; background: var(--accent); }
.progress-bar.danger { background: var(--danger); }
.copy-box { display: flex; align-items: center; gap: 10px; background: var(--code-bg); padding: 9px 12px; border-radius: 8px; flex-wrap: wrap; }
.copy-box code { flex: 1; font-family: ui-monospace, Consolas, monospace; word-break: break-all; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 10px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: middle; }
th { font-size: 12.5px; color: var(--muted); font-weight: 600; }
.kv-table th { width: 200px; }
.subtabs { display: flex; gap: 6px; margin-bottom: 16px; border-bottom: 1px solid var(--border); padding-bottom: 8px; flex-wrap: wrap; }
.subtab { padding: 6px 12px; border-radius: 6px; color: var(--muted); font-weight: 500; }
.subtab.active { background: var(--accent); color: #fff; text-decoration: none; }
.search-form { display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }
.search-form input[type=search] { flex: 1; min-width: 160px; }
.user-edit-form { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.chk { display: inline-flex; align-items: center; gap: 4px; font-size: 12.5px; white-space: nowrap; }
.quota-in { display: inline-flex; align-items: center; gap: 5px; font-size: 12.5px; }
.quota-in input { width: 76px; padding: 4px 6px; font-size: 12.5px; }
.inline-details { display: inline-block; margin-right: 6px; }
.inline-details summary { cursor: pointer; font-size: 12.5px; color: var(--accent); }
.mini-form { display: flex; gap: 6px; margin-top: 6px; }
.mini-form input { width: 125px; padding: 4px 6px; font-size: 12px; }
.task-card { display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap; margin-bottom: 0; }
.task-card p { margin: 4px 0 0; }
.task-card-v2 { display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap; margin-bottom: 0; }
.task-info { flex: 1; min-width: 260px; }
.task-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.task-head h3 { margin: 0; }
.task-info p { margin: 5px 0 0; }
.task-meta { margin-top: 6px; }
.task-controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }
.sep { border: 0; border-top: 1px solid var(--border); margin: 4px 0; }
.pager { display: flex; align-items: center; justify-content: space-between; margin-top: 12px; }
.login-wrap { max-width: 410px; margin: 7vh auto 0; }
.login-card { padding: 26px 26px; }
.brand-hero { display: flex; align-items: center; gap: 12px; margin-bottom: 20px; }
.brand-hero h1 { margin: 0; font-size: 20px; }
.brand-hero p { margin: 2px 0 0; font-size: 13px; }
.divider { display: flex; align-items: center; text-align: center; margin: 16px 0; color: var(--muted); font-size: 12px; }
.divider::before, .divider::after { content: ""; flex: 1; border-bottom: 1px solid var(--border); }
.divider span { padding: 0 10px; }
.empty-card { max-width: 620px; margin: 28px auto; text-align: center; padding: 34px 26px; }
.reader-layout { display: grid; grid-template-columns: 210px 270px 1fr; gap: 12px; align-items: start; }
@media (max-width: 960px) { .reader-layout { grid-template-columns: 1fr; } }
.reader-folders, .reader-list { padding: 12px; }
.section-title { font-size: 12px; font-weight: 700; color: var(--muted); text-transform: uppercase; padding: 4px 8px 8px; }
.side-link { display: flex; justify-content: space-between; align-items: center; padding: 7px 10px; border-radius: 6px; color: var(--fg); font-size: 13px; }
.side-link:hover { background: var(--code-bg); text-decoration: none; }
.side-link.active { background: rgba(45,91,229,0.14); color: var(--accent); font-weight: 600; }
.pill { font-size: 11px; color: var(--muted); background: var(--code-bg); padding: 1px 7px; border-radius: 999px; }
.note-list-scroll { max-height: 70vh; overflow-y: auto; }
.note-row { display: block; padding: 9px 10px; border-radius: 6px; border-bottom: 1px solid var(--border); color: var(--fg); }
.note-row:hover { background: var(--code-bg); text-decoration: none; }
.note-row.active { background: rgba(45,91,229,0.14); }
.note-title { font-weight: 500; font-size: 13.5px; }
.note-meta { font-size: 11.5px; color: var(--muted); margin-top: 2px; }
.article-head { border-bottom: 1px solid var(--border); padding-bottom: 10px; margin-bottom: 16px; }
.article-crumb { font-size: 12px; color: var(--muted); margin-bottom: 4px; }
.article-head h2 { margin: 0; font-size: 21px; }
.markdown-body img { max-width: 100%; height: auto; border-radius: 6px; }
.markdown-body pre { background: var(--code-bg); padding: 12px 14px; border-radius: 8px; overflow-x: auto; }
.markdown-body code { background: var(--code-bg); padding: 1px 5px; border-radius: 4px; font-family: ui-monospace, Consolas, monospace; font-size: 0.92em; }
.markdown-body pre code { background: transparent; padding: 0; }
.markdown-body blockquote { margin: 10px 0; padding: 4px 14px; border-left: 3px solid var(--border); color: var(--muted); }
"#;
