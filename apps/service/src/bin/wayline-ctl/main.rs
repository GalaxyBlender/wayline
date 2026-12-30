#[cfg(target_os = "linux")]
mod services;
#[cfg(target_os = "linux")]
mod update;

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
#[cfg(target_os = "linux")]
use std::{ffi::OsString, fs, process::Command as Process};
use std::{
    io::{Read, Write},
    time::Duration,
};
use tokio::{io::BufReader, time::timeout};
use wayline_service::{
    LIMIT, VERSION,
    local::{self, Instance},
};

#[derive(Parser)]
#[command(about = "Control WayLine from the command line")]
struct Args {
    #[arg(long)]
    instance: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Summary,
    Snapshot,
    Start {
        #[cfg(target_os = "linux")]
        #[arg(long, hide = true)]
        at_login: bool,
    },
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    Open,
    #[cfg(target_os = "linux")]
    /// Show or change what starts at login for this account.
    Autostart {
        #[arg(value_enum)]
        mode: Option<services::Mode>,
    },
    Stop,
    Pause,
    Resume,
    Switch {
        id: String,
        revision: u64,
    },
    /// Send a versioned JSON control request from standard input.
    Request,
    #[cfg(target_os = "linux")]
    /// Install the latest release over the installed package.
    Update {
        /// Start the calling app again once it has quit.
        #[arg(long, hide = true)]
        reopen: bool,
    },
    #[cfg(target_os = "linux")]
    /// Launch an application with nss-dns in its own mount namespace.
    Launch {
        #[arg(required = true, trailing_var_arg = true)]
        program: Vec<OsString>,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args = Args::parse();
    let instance = Instance::new(args.instance.as_deref())?;
    let request = match args.command {
        Command::Summary => json!({ "v": VERSION, "op": "summary" }),
        Command::Snapshot => json!({ "v": VERSION, "op": "snapshot" }),
        #[cfg(target_os = "linux")]
        Command::Start { at_login } if args.instance.is_none() => {
            return services::activate(instance, "start", at_login).await;
        }
        Command::Start { .. } => json!({ "v": VERSION, "op": "start" }),
        #[cfg(target_os = "linux")]
        Command::Open => {
            ensure!(args.instance.is_none(), "Cannot open a named instance");
            return services::activate(instance, "desktop_snapshot", false).await;
        }
        #[cfg(target_os = "linux")]
        Command::Autostart { mode } => {
            ensure!(
                args.instance.is_none(),
                "Named instances have no login settings"
            );
            return services::autostart(instance, mode).await;
        }
        Command::Stop => json!({ "v": VERSION, "op": "stop" }),
        Command::Pause => json!({ "v": VERSION, "op": "pause" }),
        Command::Resume => json!({ "v": VERSION, "op": "resume" }),
        Command::Switch { id, revision } => json!({
            "v": VERSION, "op": "apply", "revision": revision, "change": { "type": "switch", "id": id },
        }),
        Command::Request => {
            let mut input = Vec::new();
            std::io::stdin().take(LIMIT).read_to_end(&mut input)?;
            ensure!((input.len() as u64) < LIMIT, "Control request too large");
            serde_json::from_slice(&input).context("Invalid JSON request")?
        }
        #[cfg(target_os = "linux")]
        Command::Launch { program } => return launch(instance, &program),
        #[cfg(target_os = "linux")]
        Command::Update { reopen } => {
            return reply(&match update::run(instance, reopen).await {
                Ok(version) => json!({ "v": VERSION, "ok": true, "data": { "version": version } }),
                Err(error) => json!({
                    "v": VERSION, "ok": false, "error": format!("{error:#}"),
                    "code": if error.is::<update::Cancelled>() { "cancelled" } else { "update_failed" },
                }),
            });
        }
    };
    reply(&send(instance, &request).await?)
}

async fn send(instance: Instance<'_>, request: &Value) -> Result<Value> {
    let seconds = if request["op"] == "start" { 110 } else { 22 };
    let response: Value = timeout(Duration::from_secs(seconds), async {
        let mut stream = BufReader::new(local::connect(instance).await?);
        wayline_service::write(stream.get_mut(), request).await?;
        wayline_service::read(&mut stream).await
    })
    .await
    .context("WayLine service timed out")??;
    ensure!(
        response["v"] == VERSION,
        "Unexpected control protocol version"
    );
    Ok(response)
}

/// Prints a reply. A failed one also fails the command.
fn reply(response: &Value) -> Result<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, response)?;
    writeln!(out)?;
    drop(out);
    if response["ok"] != true {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn launch(instance: Instance<'_>, program: &[OsString]) -> Result<()> {
    let runtime = local::runtime(instance)?;
    ensure!(
        runtime.join("control.sock").exists(),
        "WayLine service unavailable"
    );
    let config = fs::read_to_string("/etc/nsswitch.conf").context("Read NSS configuration")?;
    let config = nss_with_dns(&config);
    let file = runtime.join(format!("nsswitch-{}.conf", std::process::id()));
    let mut output = local::create_private_file(&file)?;
    let status = (|| -> Result<_> {
        output.write_all(config.as_bytes())?;
        drop(output);
        Process::new("bwrap")
            .args(["--bind", "/", "/"])
            // Only replace NSS configuration; preserve existing device access.
            .args(["--dev-bind", "/dev", "/dev", "--ro-bind"])
            .arg(&file)
            .args(["/etc/nsswitch.conf", "--"])
            .args(program)
            .status()
            .context("Launch the application with Bubblewrap")
    })();
    let _ = fs::remove_file(file);
    let status = status?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn nss_with_dns(config: &str) -> String {
    let mut found = false;
    let mut output = String::new();
    for line in config.lines() {
        let Some(hosts) = line.trim_start().strip_prefix("hosts:") else {
            output.push_str(line);
            output.push('\n');
            continue;
        };
        found = true;
        let hosts = hosts.split('#').next().unwrap_or_default();
        let mut tokens = hosts.split_whitespace().peekable();
        let mut services = Vec::new();
        let mut dns = false;
        while let Some(service) = tokens.next() {
            if service == "resolve" {
                while tokens.peek().is_some_and(|token| token.starts_with('[')) {
                    for token in tokens.by_ref() {
                        if token.ends_with(']') {
                            break;
                        }
                    }
                }
            } else {
                dns |= service == "dns";
                services.push(service);
            }
        }
        if !dns {
            services.push("dns");
        }
        output.push_str("hosts: ");
        output.push_str(&services.join(" "));
        output.push('\n');
    }
    if !found {
        output.push_str("hosts: files dns\n");
    }
    output
}
