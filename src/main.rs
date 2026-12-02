//! `nndesk-server` 二进制入口：解析 CLI/环境变量/TOML 配置、初始化结构化日志并监听 Ctrl+C 优雅停机。
//!
//! @author kongweiguang

use std::process::ExitCode;

use clap::Parser;
use nndesk_server::{
    RunningServer,
    config::{CliArgs, ServerConfig},
};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

/// 服务端主入口：完成配置加载、服务启动与信号驱动的优雅关闭。
#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cli = CliArgs::parse();
    let config = match ServerConfig::from_cli(cli) {
        Ok(cfg) => cfg,
        Err(err) => {
            error!(error = %err, "加载服务端配置失败");
            return ExitCode::FAILURE;
        }
    };

    let server = match RunningServer::start(config).await {
        Ok(srv) => srv,
        Err(err) => {
            error!(error = %err, "启动 nndesk-server 失败");
            return ExitCode::FAILURE;
        }
    };

    wait_for_shutdown_signal().await;
    info!("收到停机信号，开始优雅关闭 nndesk-server");
    if let Err(err) = server.shutdown().await {
        error!(error = %err, "关闭 nndesk-server 时发生异常");
        return ExitCode::FAILURE;
    }
    info!("nndesk-server 已干净退出");
    ExitCode::SUCCESS
}

/// 初始化 `tracing` 结构化日志，默认输出 `info` 级别并支持 `RUST_LOG` 覆写。
fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("nndesk_server=info,iroh_relay=warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .try_init();
}

/// 跨平台等待 `Ctrl+C`（Linux/macOS 额外监听 `SIGTERM`）停机信号。
async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        let terminate = async {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                let _ = sig.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            _ = ctrl_c => {}
            _ = terminate => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
