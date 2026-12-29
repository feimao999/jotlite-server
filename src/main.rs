//! `jot-server` entry point: HTTP sync daemon and user administration CLI.

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use jot_server::{build_router, AppState, Config, ServerStore};
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "jot-server",
    version,
    about = "JotLite low-footprint sync server"
)]
struct Cli {
    /// Path to optional TOML configuration file (also configurable via JOT_CONFIG)
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the HTTP sync server (default)
    Serve,
    /// Manage user accounts
    User {
        #[command(subcommand)]
        action: UserAction,
    },
}

#[derive(Subcommand)]
enum UserAction {
    /// Create a new user account
    Add {
        email: String,
        /// Password (optional; reads from JOT_PASSWORD env var or stdin prompt if omitted)
        #[arg(short, long)]
        password: Option<String>,
        /// Grant administrator privileges
        #[arg(long, default_value_t = false)]
        admin: bool,
    },
    /// List existing users
    List,
    /// Grant or revoke administrator privileges
    SetAdmin {
        email: String,
        #[arg(long)]
        admin: bool,
    },
    /// Reset a user's password
    Passwd {
        email: String,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Delete a user account and all synced data
    Delete { email: String },
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let cfg = Config::load(cli.config.as_deref())?;
    let store = Arc::new(
        ServerStore::open(&cfg.db_path(), &cfg.blobs_dir(), cfg.session_ttl_days)
            .context("failed to open jot-server storage")?,
    );

    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => {
            if let (Some(email), Some(pw)) = (&cfg.admin_email, &cfg.admin_password) {
                let created = store.sync_managed_local_admin(email, pw, cfg.admin_enabled)?;
                info!(
                    email = %email,
                    created = created,
                    enabled = cfg.admin_enabled,
                    "synced compose-managed local administrator account"
                );
            }
            let sched_store = Arc::clone(&store);
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(600));
                loop {
                    ticker.tick().await;
                    let s = Arc::clone(&sched_store);
                    if let Ok(results) =
                        tokio::task::spawn_blocking(move || s.run_due_tasks()).await
                    {
                        for (task_key, outcome) in results {
                            match outcome {
                                Ok(summary) => info!(
                                    task = %task_key,
                                    summary = %summary,
                                    "scheduled maintenance task finished"
                                ),
                                Err(err) => tracing::warn!(
                                    task = %task_key,
                                    error = %err,
                                    "scheduled maintenance task failed"
                                ),
                            }
                        }
                    }
                }
            });
            let state = AppState::new(store, &cfg);
            let tz_label = state.timezone_label.clone();
            let app = build_router(state, &cfg);
            let listener = TcpListener::bind(&cfg.listen)
                .await
                .with_context(|| format!("failed to bind {}", cfg.listen))?;
            info!(
                listen = %cfg.listen,
                data_dir = %cfg.data_dir.display(),
                timezone = %tz_label,
                "jot-server listening"
            );
            axum::serve(listener, app)
                .with_graceful_shutdown(shutdown_signal())
                .await?;
        }
        Command::User { action } => match action {
            UserAction::Add {
                email,
                password,
                admin,
            } => {
                let pw = resolve_password(password)?;
                let user = store.create_user_with_options(&email, &pw, admin, 0)?;
                println!(
                    "Created user {} (id: {}, admin: {})",
                    user.email, user.id, user.is_admin
                );
            }
            UserAction::List => {
                let users = store.list_users()?;
                if users.is_empty() {
                    println!("No users found.");
                } else {
                    for u in users {
                        let role = if u.is_admin { "admin" } else { "user" };
                        let status = if u.is_disabled { "disabled" } else { "active" };
                        let auth = if u.is_oidc { "oidc" } else { "local" };
                        println!("{}\t{}\t{}\t{}\t{}", u.id, u.email, role, status, auth);
                    }
                }
            }
            UserAction::SetAdmin { email, admin } => {
                store.set_user_admin_by_email(&email, admin)?;
                println!("Updated admin={admin} for {email}");
            }
            UserAction::Passwd { email, password } => {
                let pw = resolve_password(password)?;
                store.update_user_password(&email, &pw)?;
                println!("Updated password for {email}");
            }
            UserAction::Delete { email } => {
                store.delete_user(&email)?;
                println!("Deleted user {email}");
            }
        },
    }

    Ok(())
}

fn resolve_password(cli_pw: Option<String>) -> anyhow::Result<String> {
    if let Some(pw) = cli_pw {
        if pw.is_empty() {
            bail!("password cannot be empty");
        }
        return Ok(pw);
    }
    if let Ok(env_pw) = std::env::var("JOT_PASSWORD") {
        if !env_pw.is_empty() {
            return Ok(env_pw);
        }
    }
    print!("Password: ");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    let trimmed = buf.trim_end_matches(['\r', '\n']).to_string();
    if trimmed.is_empty() {
        bail!("password cannot be empty");
    }
    Ok(trimmed)
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    info!("received shutdown signal, exiting gracefully");
}
