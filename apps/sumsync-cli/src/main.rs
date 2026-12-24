#![forbid(unsafe_code)]
//! Headless CLI frontend (`sumsync`) for **SumSync** (`docs/specs/cli.md`).

mod auth_store;
mod cli;
mod commands;
mod format;
mod progress;
mod remote_store;
mod timing;

use std::process::ExitCode;

use clap::Parser;
use tokio_util::sync::CancellationToken;

use crate::cli::{Cli, resolve_state_db_path};

#[tokio::main]
async fn main() -> ExitCode {
    let parsed = Cli::parse();
    let state_db = resolve_state_db_path(parsed.state_db);
    sumsync_remote::set_warning_sink(progress::eprint_line);

    let cancel = CancellationToken::new();
    let signal_cancel = cancel.clone();
    tokio::spawn(async move {
        if wait_for_shutdown_signal().await {
            progress::eprint_line("Received interrupt signal; cancelling gracefully...");
            signal_cancel.cancel();
        }
    });

    match commands::dispatch(&state_db, parsed.command, cancel).await {
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn wait_for_shutdown_signal() -> bool {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            res = tokio::signal::ctrl_c() => res.is_ok(),
            () = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => true,
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.is_ok()
    }
}
