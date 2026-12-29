//! Public note sharing: Markdown -> sanitized HTML rendering and standalone reading page.

use std::collections::{HashMap, HashSet};

use comrak::{markdown_to_html, Options};

use crate::db::PublicShareRecord;

/// Renders Markdown into sanitized HTML, rewriting `:/<id>` links to `{resource_prefix}/{id}`.
pub fn render_markdown_with_prefix(resource_prefix: &str, markdown: &str) -> (String, bool, bool) {
    let mut options = Options::default();
    options.extension.strikethrough = true;
    options.extension.tagfilter = true;
    options.extension.table = true;
    options.extension.autolink = true;
    options.extension.tasklist = true;
    options.extension.superscript = true;
    options.extension.footnotes = true;
    options.extension.math_dollars = true;
    options.extension.math_code = true;
    options.render.unsafe_ = false;

    let rewritten = rewrite_resource_links(resource_prefix, markdown);
    let raw_html = markdown_to_html(&rewritten, &options);
    let has_math = raw_html.contains("data-math-style=");
    let has_mermaid = raw_html.contains("language-mermaid");

    let sanitized = sanitize_shared_html(&raw_html);
    (sanitized, has_math, has_mermaid)
}

/// Renders a shared note's Markdown into sanitized HTML, rewriting `:/<id>` links
/// to `/s/{share_id}/r/{id}` so embedded images and attachments load cleanly.
pub fn render_shared_markdown(share_id: &str, markdown: &str) -> (String, bool, bool) {
    render_markdown_with_prefix(&format!("/s/{share_id}/r"), markdown)
}

fn rewrite_resource_links(resource_prefix: &str, input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'(' && i + 3 < bytes.len() && bytes[i + 1] == b':' && bytes[i + 2] == b'/' {
            let start = i + 3;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_hexdigit() || bytes[end] == b'-') {
                end += 1;
            }
            if end - start >= 16 {
                let normalized: String = input[start..end]
                    .chars()
                    .filter(|c| *c != '-')
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                out.push('(');
                out.push_str(resource_prefix);
                out.push('/');
                out.push_str(&normalized);
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn sanitize_shared_html(html: &str) -> String {
    let mut builder = ammonia::Builder::default();

    let extra_tags: HashSet<&str> = ["input", "section", "span", "div"].into_iter().collect();
    builder.add_tags(extra_tags);

    let schemes: HashSet<&str> = ["http", "https", "mailto"].into_iter().collect();
    builder.url_schemes(schemes);
    builder.url_relative(ammonia::UrlRelative::PassThrough);

    let mut tag_attrs: HashMap<&str, HashSet<&str>> = HashMap::new();
    tag_attrs.insert(
        "input",
        ["type", "checked", "disabled"].into_iter().collect(),
    );
    tag_attrs.insert("code", ["class", "data-math-style"].into_iter().collect());
    tag_attrs.insert("pre", ["class", "lang"].into_iter().collect());
    tag_attrs.insert("span", ["class", "data-math-style"].into_iter().collect());
    tag_attrs.insert("div", ["class"].into_iter().collect());
    tag_attrs.insert("section", ["class", "data-footnotes"].into_iter().collect());
    tag_attrs.insert(
        "a",
        [
            "href",
            "title",
            "id",
            "data-footnote-ref",
            "data-footnote-backref",
        ]
        .into_iter()
        .collect(),
    );
    tag_attrs.insert("li", ["id"].into_iter().collect());
    tag_attrs.insert("sup", ["class"].into_iter().collect());

    for (tag, attrs) in tag_attrs {
        builder.add_tag_attributes(tag, attrs);
    }

    builder.clean(html).to_string()
}

/// Renders a clean, self-contained HTML page for a publicly shared note.
/// KaTeX / Mermaid scripts are included only when actually used by the note.
pub fn render_public_share_page(share: &PublicShareRecord) -> String {
    let title_esc = escape_html(if share.title.trim().is_empty() {
        "无标题笔记"
    } else {
        share.title.trim()
    });

    let math_head = if share.has_math {
        r#"<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/katex@0.16.11/dist/katex.min.css" crossorigin="anonymous" />
<script defer src="https://cdn.jsdelivr.net/npm/katex@0.16.11/dist/katex.min.js" crossorigin="anonymous"></script>"#
    } else {
        ""
    };

    let math_script = if share.has_math {
        r#"<script>
window.addEventListener('DOMContentLoaded', () => {
  if (!window.katex) return;
  document.querySelectorAll('[data-math-style]').forEach((el) => {
    const displayMode = el.getAttribute('data-math-style') === 'display';
    try {
      window.katex.render(el.textContent || '', el, { displayMode, throwOnError: false });
    } catch {}
  });
});
</script>"#
    } else {
        ""
    };

    let mermaid_script = if share.has_mermaid {
        r#"<script type="module">
import mermaid from 'https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs';
const isDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
mermaid.initialize({ startOnLoad: false, theme: isDark ? 'dark' : 'default', securityLevel: 'strict' });
const blocks = document.querySelectorAll('pre > code.language-mermaid');
let i = 0;
for (const code of blocks) {
  const pre = code.parentElement;
  if (!pre) continue;
  try {
    const { svg } = await mermaid.render('m-' + (++i), code.textContent || '');
    const wrap = document.createElement('div');
    wrap.className = 'mermaid-diagram';
    wrap.innerHTML = svg;
    pre.replaceWith(wrap);
  } catch {}
}
</script>"#
    } else {
        ""
    };

    format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="noindex, nofollow" />
  <title>{title_esc} — JotLite</title>
  {math_head}
  <style>
    :root {{
      color-scheme: light dark;
      --bg: #ffffff;
      --surface: #f8fafc;
      --text: #0f172a;
      --muted: #64748b;
      --border: #e2e8f0;
      --accent: #2563eb;
      --code-bg: #f1f5f9;
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --bg: #0f172a;
        --surface: #1e293b;
        --text: #e2e8f0;
        --muted: #94a3b8;
        --border: #334155;
        --accent: #60a5fa;
        --code-bg: #1e293b;
      }}
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
      line-height: 1.75;
    }}
    .wrap {{
      max-width: 820px;
      margin: 0 auto;
      padding: 36px 22px 64px;
    }}
    header.note-header {{
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
      margin-bottom: 24px;
    }}
    header.note-header h1 {{
      margin: 0 0 8px;
      font-size: 2rem;
      line-height: 1.25;
      text-wrap: balance;
    }}
    .meta {{
      font-size: 13px;
      color: var(--muted);
    }}
    article.prose img {{
      max-width: 100%;
      height: auto;
      border-radius: 8px;
    }}
    article.prose pre {{
      background: var(--code-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
      overflow-x: auto;
      font-size: 0.9em;
    }}
    article.prose code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      background: var(--code-bg);
      padding: 2px 5px;
      border-radius: 4px;
      font-size: 0.9em;
    }}
    article.prose pre code {{
      background: transparent;
      padding: 0;
    }}
    article.prose blockquote {{
      margin: 1em 0;
      padding: 4px 16px;
      border-left: 4px solid var(--accent);
      background: var(--surface);
      color: var(--muted);
      border-radius: 0 6px 6px 0;
    }}
    article.prose table {{
      width: 100%;
      border-collapse: collapse;
      margin: 16px 0;
      display: block;
      overflow-x: auto;
    }}
    article.prose th, article.prose td {{
      border: 1px solid var(--border);
      padding: 8px 12px;
      text-align: left;
    }}
    article.prose th {{
      background: var(--surface);
    }}
    article.prose a {{
      color: var(--accent);
    }}
    .mermaid-diagram {{
      display: flex;
      justify-content: center;
      margin: 16px 0;
    }}
    footer.page-footer {{
      margin-top: 48px;
      padding-top: 16px;
      border-top: 1px solid var(--border);
      font-size: 12.5px;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
    }}
    @media print {{
      .wrap {{ padding: 0; max-width: none; }}
      footer.page-footer {{ display: none; }}
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="note-header">
      <h1>{title_esc}</h1>
      <div class="meta">由 JotLite 公开分享</div>
    </header>
    <article class="prose">{body}</article>
    <footer class="page-footer">
      <span>Published with JotLite</span>
      <span>只读快照</span>
    </footer>
  </div>
  {math_script}
  {mermaid_script}
</body>
</html>"#,
        body = share.rendered_html
    )
}

pub fn render_not_found_page() -> String {
    r#"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>分享不存在或已失效 — JotLite</title>
  <style>
    :root { color-scheme: light dark; }
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      font-family: system-ui, -apple-system, sans-serif;
      background: Canvas; color: CanvasText; padding: 24px;
    }
    main { text-align: center; max-width: 420px; }
    h1 { margin: 0 0 8px; font-size: 22px; }
    p { margin: 0; opacity: 0.72; font-size: 14px; }
  </style>
</head>
<body>
  <main>
    <h1>分享链接不存在或已失效</h1>
    <p>该笔记可能已被作者取消分享，或链接已过期。</p>
  </main>
</body>
</html>"#
        .to_string()
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
