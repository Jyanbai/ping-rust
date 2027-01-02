mod acme;
mod chain_proxy;
mod cli;
mod client;
mod config;
mod deployment;
mod fast_add;
mod github_api;
mod h2mux;
mod install_self;
mod installer;
mod menu;
mod operations;
mod performance;
mod self_update;
mod service;
mod shoes_compat;
mod sni;
mod sni_probe;
mod sudoku;
mod users;
mod utils;
mod versions;
mod vless_encryption;
mod yaml;

// 需要 shoes 的测试共用的路径读取；集成测试通过 #[path] 引用同一份源码。
#[cfg(test)]
#[path = "../tests/support/shoes_e2e.rs"]
mod shoes_e2e;
#[cfg(test)]
mod shoes_e2e_tests;
#[cfg(all(test, unix))]
#[path = "../tests/support/test_executable.rs"]
mod test_executable;

use anyhow::Result;
use clap::Parser;
use std::future::Future;
use tokio::sync::Mutex;

static INTERRUPT_EXIT: Mutex<()> = Mutex::const_new(());

#[tokio::main]
async fn main() -> Result<()> {
    let interrupt = tokio::signal::ctrl_c();
    tokio::pin!(interrupt);
    // Poll once before entering blocking terminal prompts to install the handler.
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(result) = interrupt.as_mut().poll(cx) {
            return std::task::Poll::Ready(result);
        }
        std::task::Poll::Ready(Ok(()))
    })
    .await?;
    tokio::spawn(async {
        while tokio::signal::ctrl_c().await.is_ok() {
            if let Ok(_guard) = INTERRUPT_EXIT.try_lock() {
                restore_cursor_and_exit();
            }
        }
    });
    if cli::is_version_request(std::env::args()) {
        let (stdout, stderr) = cli::version_output();
        println!("{stdout}");
        eprintln!("{stderr}");
        return Ok(());
    }
    if std::path::Path::new(utils::STATE_FILE).exists() {
        if let Ok(state) = config::load_state() {
            for profile in &state.profiles {
                if let Some(warning) = profile.socks5_risk_warning() {
                    eprintln!("{warning}");
                }
            }
        }
    }
    let result = cli::run(cli::Cli::parse()).await;
    if result.as_ref().is_err_and(is_interrupted) {
        restore_cursor_and_exit();
    }
    result
}

fn is_interrupted(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::Interrupted)
    })
}

fn restore_cursor_and_exit() -> ! {
    sni::cleanup_on_interrupt();
    let _ = restore_cursor(&mut std::io::stdout());
    std::process::exit(130)
}

fn restore_cursor(output: &mut impl std::io::Write) -> std::io::Result<()> {
    output.write_all(b"\x1b[?25h\n")?;
    output.flush()
}

#[cfg(test)]
mod signal_tests {
    #[test]
    fn interrupt_restores_cursor_and_starts_a_new_line() {
        let mut output = Vec::new();
        super::restore_cursor(&mut output).unwrap();
        assert_eq!(output, b"\x1b[?25h\n");
    }
}
