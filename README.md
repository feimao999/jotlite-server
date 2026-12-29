# JotLite Server

低资源占用的单文件自建笔记同步服务端（Rust + Axum + SQLite WAL），搭配 [JotLite 桌面客户端](https://github.com/feimao999/jotlite) 使用。

## 特性

- **极低占用静态镜像**：基于 `FROM scratch` 静态 musl 编译，Docker 镜像 < 15 MB，运行内存约数 MB
- **增量同步协议 v1**：乐观并发（`If-Match` / `rev`）、分页 `delta`、`batch` 批量提交、`/api/blobs` 附件流式传输；开启客户端 E2EE 后服务端仅保存不可读密文
- **Web 管理控制台（SSR，零前端构建依赖）**：
  - 用户管理与存储配额控制
  - Compose 独占管控的应急本地管理员开关（`JOT_ADMIN_ENABLED`）
  - **Authentik / 标准 OIDC（PKCE S256）单点登录**（支持在 `/admin/settings` 网页端热更新配置，无需重启容器）
  - 定时维护任务（会话清理、孤立附件 GC 等，支持界面启停与手动执行）
  - 在线只读笔记查看（自动保护 E2EE 加密笔记）
- **公开笔记分享页（`/s/{share_id}`）**：显式明文快照、支持有效期与随时撤销、内嵌附件直出（`/s/{share_id}/r/{res_id}`）

## Docker Compose 快速部署

完整示例见 [`deploy/docker-compose.example.yml`](deploy/docker-compose.example.yml)：

```yaml
services:
  jot-server:
    image: ghcr.io/feimao999/jotlite-server:latest
    container_name: jot-server
    restart: unless-stopped
    ports:
      - "22400:22300"
    environment:
      TZ: "Asia/Shanghai"
      JOT_ADMIN_EMAIL: "admin@example.com"
      JOT_ADMIN_PASSWORD: "change-me-strong-password"
      JOT_ADMIN_ENABLED: "true"
    volumes:
      - jot_data:/data

volumes:
  jot_data:
```

启动后访问 `http://<你的主机>:22400` 登录管理后台；在 `/admin/settings` 中配置好 Authentik / OIDC 并将你的 SSO 账号设为管理员后，即可把 `JOT_ADMIN_ENABLED` 设为 `"false"` 并重启容器以禁用本地应急管理员。

## 本地开发与测试

```bash
# 添加用户
cargo run -- user add you@example.com

# 启动服务端（默认监听 0.0.0.0:22300，数据目录 ./data）
cargo run -- serve

# 格式化、静态检查与测试
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

协议细节见 [`docs/sync-protocol.md`](docs/sync-protocol.md)。

## 许可证

本项目采用 **GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)** 许可证，详见 [LICENSE](LICENSE)。
