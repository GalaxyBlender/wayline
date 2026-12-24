mod capture;
mod control;
mod downloads;
mod https;
mod outbound;
mod probe;
mod server;
mod store;
mod subscriptions;
mod updates;
mod upstream;

use anyhow::Result;
use clap::Parser;
use std::{env, io, path::PathBuf, sync::Arc, thread};
use tokio::sync::{Mutex, Semaphore, oneshot};
use wayline_service::local::{self, Instance, Listener};

#[derive(Parser)]
#[command(about = "WayLine user service")]
struct Args {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    instance: Option<String>,
    #[cfg(target_os = "linux")]
    #[arg(long)]
    helper: Option<PathBuf>,
    /// The Mach service of the network extension
    #[cfg(target_os = "macos")]
    #[arg(long)]
    extension: Option<String>,
    #[arg(long)]
    start: bool,
    /// Stop when standard input closes, as it does when the parent ends.
    #[arg(long)]
    attached: bool,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_new(
        env::var("RUST_LOG").unwrap_or_else(|_| "info".into()),
    )?;
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .init();
    let args = Args::parse();
    let instance = Instance::new(args.instance.as_deref())?;
    let mut listener = Listener::bind(instance)?;
    let config = match args.config {
        Some(config) => config,
        None => local::config_path(instance)?,
    };
    #[cfg(target_os = "linux")]
    let backend = capture::Backend::new(args.helper, args.instance.is_some());
    #[cfg(target_os = "macos")]
    let backend = capture::Backend::new(args.extension)?;
    #[cfg(windows)]
    let backend = capture::Backend::new();
    let capture = capture::Capture::new(backend, local::runtime(instance)?);
    let mut server = server::Server::new(config, capture)?;
    if args.start {
        server.start().await?;
    }
    let server = Arc::new(Mutex::new(server));
    let refresh = tokio::spawn(updates::refresh_due(server.clone()));
    let shutdown = async {
        tokio::select! {
            result = local::shutdown() => result,
            () = input_closed(), if args.attached => Ok(()),
        }
    };
    tokio::pin!(shutdown);
    let requests = Arc::new(Semaphore::new(32));
    tracing::info!("WayLine user service ready");
    let result = loop {
        let stream = tokio::select! {
            result = &mut shutdown => break result.map_err(Into::into),
            accepted = listener.accept() => match accepted {
                Ok(stream) => stream,
                Err(error) => break Err(error),
            },
        };
        if let Ok(permit) = requests.clone().try_acquire_owned() {
            let server = server.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(error) = control::serve(stream, server).await {
                    tracing::debug!(%error, "Control request dropped");
                }
            });
        }
    };
    refresh.abort();
    server.lock().await.stop().await;
    result
}

async fn input_closed() {
    let (closed, wait) = oneshot::channel();
    // Tokio would wait for its own blocking read before the program ends.
    thread::spawn(move || {
        let _ = io::copy(&mut io::stdin(), &mut io::sink());
        let _ = closed.send(());
    });
    let _ = wait.await;
}
