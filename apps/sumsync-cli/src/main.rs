#![forbid(unsafe_code)]
//! Headless CLI frontend (`sumsync`) for **SumSync** (`docs/specs/cli.md`).

mod auth_store;
mod cli;
mod commands;
mod format;
mod progress;
mod remote_store;
mod timing;

use std::io::Write as _;
use std::process::ExitCode;

use clap::Parser;
use tokio_util::sync::CancellationToken;

use crate::cli::{Cli, resolve_state_db_path};

/// Standard POSIX exit code for interruption by `SIGINT` (`128 + 2`).
const FORCE_EXIT_CODE: i32 = 130;

const FIRST_INTERRUPT_MSG: &str =
    "Received interrupt signal; cancelling gracefully... (press Ctrl+C again to force exit)";
const SECOND_INTERRUPT_MSG: &str = "Received second interrupt signal; forcing immediate exit.";

#[tokio::main]
async fn main() -> ExitCode {
    let parsed = Cli::parse();
    let state_db = resolve_state_db_path(parsed.state_db);
    sumsync_remote::set_warning_sink(progress::eprint_line);

    let cancel = CancellationToken::new();
    let signal_cancel = cancel.clone();
    tokio::spawn(async move {
        let mut signals = OsShutdownSignals::new();
        if let ShutdownOutcome::ForceExit(code) =
            run_shutdown_signals(signal_cancel, &mut signals, progress::eprint_line).await
        {
            let _ = std::io::stderr().flush();
            std::process::exit(code);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShutdownOutcome {
    NoSignal,
    CancelledOnly,
    ForceExit(i32),
}

trait ShutdownSignalSource {
    async fn next_signal(&mut self) -> bool;
}

struct OsShutdownSignals {
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
}

impl OsShutdownSignals {
    fn new() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Self {
                sigterm: signal(SignalKind::terminate()).ok(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }
}

impl ShutdownSignalSource for OsShutdownSignals {
    async fn next_signal(&mut self) -> bool {
        #[cfg(unix)]
        {
            let sigterm = &mut self.sigterm;
            tokio::select! {
                res = tokio::signal::ctrl_c() => res.is_ok(),
                () = async {
                    if let Some(s) = sigterm.as_mut() {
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
}

async fn run_shutdown_signals<S: ShutdownSignalSource>(
    cancel: CancellationToken,
    signals: &mut S,
    mut notify: impl FnMut(&str),
) -> ShutdownOutcome {
    if !signals.next_signal().await {
        return ShutdownOutcome::NoSignal;
    }
    notify(FIRST_INTERRUPT_MSG);
    cancel.cancel();

    if signals.next_signal().await {
        notify(SECOND_INTERRUPT_MSG);
        return ShutdownOutcome::ForceExit(FORCE_EXIT_CODE);
    }
    ShutdownOutcome::CancelledOnly
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    struct MockSignals(VecDeque<bool>);

    impl ShutdownSignalSource for MockSignals {
        fn next_signal(&mut self) -> impl std::future::Future<Output = bool> {
            std::future::ready(self.0.pop_front().unwrap_or(false))
        }
    }

    #[tokio::test]
    async fn shutdown_signals_no_signal_does_not_cancel() {
        let cancel = CancellationToken::new();
        let mut signals = MockSignals(VecDeque::from([false]));
        let mut msgs = Vec::new();
        let outcome = run_shutdown_signals(cancel.clone(), &mut signals, |m| {
            msgs.push(m.to_owned());
        })
        .await;
        assert_eq!(outcome, ShutdownOutcome::NoSignal);
        assert!(!cancel.is_cancelled());
        assert_eq!(msgs, Vec::<String>::new());
    }

    #[tokio::test]
    async fn shutdown_signals_first_cancels_cooperatively_with_hint() {
        let cancel = CancellationToken::new();
        let mut signals = MockSignals(VecDeque::from([true, false]));
        let mut msgs = Vec::new();
        let outcome = run_shutdown_signals(cancel.clone(), &mut signals, |m| {
            msgs.push(m.to_owned());
        })
        .await;
        assert_eq!(outcome, ShutdownOutcome::CancelledOnly);
        assert!(cancel.is_cancelled());
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].contains("press Ctrl+C again to force exit"));
    }

    #[tokio::test]
    async fn shutdown_signals_second_requests_force_exit_130() {
        let cancel = CancellationToken::new();
        let mut signals = MockSignals(VecDeque::from([true, true]));
        let mut msgs = Vec::new();
        let outcome = run_shutdown_signals(cancel.clone(), &mut signals, |m| {
            msgs.push(m.to_owned());
        })
        .await;
        assert_eq!(outcome, ShutdownOutcome::ForceExit(130));
        assert!(cancel.is_cancelled());
        assert_eq!(msgs.len(), 2);
        assert!(msgs[0].contains("cancelling gracefully"));
        assert!(msgs[1].contains("forcing immediate exit"));
    }
}
