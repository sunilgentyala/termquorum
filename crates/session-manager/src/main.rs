//! `termquorumd`: the per-user TermQuorum daemon.

use clap::Parser;
use termquorum_protocol::Paths;

#[derive(Parser)]
#[command(name = "termquorumd", version, about = "TermQuorum per-user session and policy daemon")]
struct Args {
    /// Use this directory for configuration, data and the IPC endpoint
    /// instead of the platform default (same as TERMQUORUM_HOME).
    #[arg(long)]
    home: Option<std::path::PathBuf>,
    /// Log as JSON lines.
    #[arg(long)]
    log_json: bool,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let filter = tracing_subscriber::EnvFilter::try_from_env("TERMQUORUM_LOG").unwrap_or_else(|_| "info".into());
    if args.log_json {
        tracing_subscriber::fmt().with_env_filter(filter).json().with_writer(std::io::stderr).init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();
    }
    let paths = match args.home {
        Some(h) => Paths::under(h),
        None => Paths::resolve()?,
    };
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async move {
        let daemon = termquorum_daemon::Daemon::open(paths, None)?;
        if daemon.settings.restore_on_start {
            let d = daemon.clone();
            tokio::spawn(async move {
                match d.restore(&[]).await {
                    Ok(r) => tracing::info!(restored = r.restored.len(), failed = r.failed.len(), "restored saved sessions"),
                    Err(e) => tracing::warn!(error = %e.message, "could not restore saved sessions"),
                }
            });
        }
        termquorum_daemon::server::serve(daemon).await
    })
}
