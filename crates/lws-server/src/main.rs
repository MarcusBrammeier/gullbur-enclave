//! `gullbur-lws` binary: CLI parsing, storage/worker startup, HTTP serving.

use lws_server::cli::{CliConfig, is_loopback, usage};
use lws_server::{AppState, app};

fn fail(message: &str, code: i32) -> ! {
    eprintln!("gullbur-lws: {message}");
    std::process::exit(code)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print!("{}", usage());
        return;
    }
    let config = match CliConfig::parse(&args) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("gullbur-lws: {error}\n");
            eprint!("{}", usage());
            std::process::exit(2);
        }
    };

    if !is_loopback(&config.bind) {
        tracing::warn!(
            "bind address {} is not loopback; this server holds Monero view keys — expose it only behind your own transport security",
            config.bind
        );
        eprintln!(
            "WARN: bind address {} is not loopback; this server holds view keys",
            config.bind
        );
    }

    let mut limits = lws_server::state::LwsLimits::default();
    limits.max_scan_window = config.max_scan_window;
    let state = match AppState::open_with_proxy(
        &config.data_dir,
        &config.daemon,
        config.proxy.as_deref(),
        limits,
    ) {
        Ok(state) => state,
        Err(error) => fail(&format!("failed to open data directory: {error}"), 1),
    };

    let worker_state = state.clone();
    let poll_secs = config.poll_secs;
    tokio::spawn(async move {
        lws_server::worker::run_worker(worker_state, poll_secs).await;
    });

    let listener = match tokio::net::TcpListener::bind(config.bind).await {
        Ok(listener) => listener,
        Err(error) => fail(&format!("failed to bind {}: {error}", config.bind), 1),
    };
    tracing::info!(
        "gullbur-lws listening on {} (daemon {}, data dir {})",
        config.bind,
        config.daemon,
        config.data_dir.display()
    );
    eprintln!(
        "gullbur-lws listening on {} (daemon {}, data dir {})",
        config.bind,
        config.daemon,
        config.data_dir.display()
    );
    if let Err(error) = axum::serve(listener, app(state)).await {
        fail(&format!("server error: {error}"), 1);
    }
}
