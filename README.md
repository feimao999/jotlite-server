<div align="center">

# JotLite Server

**极轻量的单文件自建笔记同步服务端**  
*Rust + Axum + SQLite WAL · `FROM scratch` 镜像 < 15 MB · 内置网页管理后台与 Authentik OIDC SSO*

[![Release](https://img.shields.io/github/v/release/feimao999/jotlite-server?style=flat-square&color=2D6CDF)](https://github.com/feimao999/jotlite-server/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/feimao999/jotlite-server/ci.yml?style=flat-square&label=CI)](https://github.com/feimao999/jotlite-server/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/github/license/feimao999/jotlite-server?style=flat-square&color=blue)](LICENSE)
[![Container](https://img.shields.io/badge/ghcr.io-jotlite--server-2496ED?style=flat-square&logo=docker&logoColor=white)](https://github.com/feimao999/jotlite-server/pkgs/container/jotlite-server)

[Docker 快速部署](#docker-compose-快速部署) · [桌面客户端 (`jotlite`)](https://github.com/feimao999/jotlite) · [同步协议文档](docs/sync-protocol.md)

</div>

---

## 核心特性

| 特性 | 说明 |
| :--- | :--- |
| **极致轻量** | 静态 musl 编译单文件 + `FROM scratch` 镜像（**< 15 MB**），内置 SQLite（WAL 模式），无需外接 PostgreSQL 或 Redis，闲置内存仅数 MB |
| **增量同步协议 v1** | 乐观并发控制（`If-Match` / `rev`）、分页 `delta`、`batch` 批量提交与 `/api/blobs` 附件流式传输；客户端开启 E2EE 后服务端仅保存不可读密文 |
| **Web 管理控制台** | 纯服务端渲染（SSR，零前端构建依赖），支持用户与配额管理、定时维护任务（会话清理 / 孤立附件 GC）启停与手动触发、在线只读笔记浏览（自动保护 E2EE 加密笔记） |
| **Authentik / OIDC SSO** | 支持标准 OIDC（PKCE S256）单点登录与首次登录自动建号，**可在 `/admin/settings` 网页界面直接配置并热生效，无需重启容器** |
| **安全应急管理员** | 单一本地应急管理员账号由 Compose 环境变量独占管控（`JOT_ADMIN_ENABLED`），授权给 OIDC 管理员后可随时在 Compose 一键禁用 |
| **公开笔记分享页** | 支持生成 `/s/{share_id}` 公开只读快照链接，支持设置有效期、随时撤销及内嵌附件直出（`/s/{share_id}/r/{res_id}`） |

---

## Docker Compose 快速部署

完整示例文件见 [`deploy/docker-compose.example.yml`](deploy/docker-compose.example.yml)：

```yaml
services:
  jot-server:
    image: ghcr.io/feimao999/jotlite-server:latest
    container_name: jot-server
    restart: unless-stopped
    ports:
      - "22400:22300"
    environment:
      # 服务器时区（用于 Web 界面时间显示与日志）
      TZ: "Asia/Shanghai"

      # 应急本地管理员（仅通过 Compose 管控，网页端无法修改或禁用）
      JOT_ADMIN_EMAIL: "admin@example.com"
      JOT_ADMIN_PASSWORD: "change-me-strong-password"
      JOT_ADMIN_ENABLED: "true"
    volumes:
      - jot_data:/data

volumes:
  jot_data:
```

### 推荐初始化步骤

1. 修改上述 `JOT_ADMIN_EMAIL` 与 `JOT_ADMIN_PASSWORD`，执行 `docker compose up -d` 启动服务。
2. 浏览器访问 `http://<你的主机>:22400`（或你的 HTTPS 反代域名），使用应急本地管理员登录。
3. 前往 **`/admin/settings`** 填写 Authentik / OIDC 配置并保存（**即时热生效**，无需重启容器）。
4. 使用 Authentik 账号登录一次，再回到 **`/admin/users`** 将该账号提升为管理员。
5. 将 Compose 中的 `JOT_ADMIN_ENABLED` 改为 `"false"` 并重启容器，关闭应急本地管理员。

---

## 常用环境变量

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `JOT_LISTEN` | `0.0.0.0:22300` | 服务监听地址与端口 |
| `JOT_DATA_DIR` | `/data` | SQLite 数据库与附件存储目录 |
| `TZ` | `UTC` | 时区（如 `Asia/Shanghai`） |
| `JOT_ADMIN_EMAIL` | — | 应急本地管理员邮箱 |
| `JOT_ADMIN_PASSWORD` | — | 应急本地管理员密码（启动时自动同步） |
| `JOT_ADMIN_ENABLED` | `true` | 是否启用应急本地管理员（设为 `false` 立即禁用） |
| `JOT_SESSION_TTL_DAYS` | `90` | 登录会话有效期（天） |
| `JOT_MAX_BODY_MB` | `50` | 单次请求体大小上限（MB） |
| `RUST_LOG` | `info` | 日志级别（`error` / `warn` / `info` / `debug`） |

更多配置项（含 TOML 配置文件方式）见 [`deploy/jot-server.example.toml`](deploy/jot-server.example.toml)。

---

## 本地运行与开发

```bash
# 添加普通用户
cargo run -- user add you@example.com

# 启动服务端（默认监听 0.0.0.0:22300，数据目录 ./data）
cargo run -- serve

# 格式检查、静态分析与完整集成测试
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

---

## 项目结构

```text
jotlite-server/
├─ src/                # Axum 路由、SQLite 存储、OIDC PKCE、分享页、定时任务与 SSR 管理后台
├─ crates/jot-model/   # 同步协议 v1 / 分享 / OIDC 数据模型
├─ tests/              # 服务端 API、分页 delta、OIDC、分享与 Web 后台集成测试
├─ deploy/             # Docker Compose 与 TOML 配置示例
├─ docs/               # 同步协议说明（docs/sync-protocol.md）
└─ Dockerfile          # 多阶段 musl 静态编译 Scratch 镜像构建文件
```

---

## 许可证

本项目采用 **GNU Affero General Public License v3.0 or later ([AGPL-3.0-or-later](LICENSE))** 开源。
