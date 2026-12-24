//! Learns from the helper which names the applications looked up with the
//! Windows resolver. Their queries come from a system service, so capture
//! doesn't see who asked.

use super::{Identity, Session};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::VecDeque,
    convert::Infallible,
    fs::OpenOptions,
    os::windows::{
        fs::OpenOptionsExt,
        io::{IntoRawHandle, OwnedHandle},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader, split},
    net::windows::named_pipe::NamedPipeClient,
    sync::{mpsc, oneshot},
    time::timeout,
};
use wayline_windows_abi::{HELPER_SID, Lookup, PIPE, PIPE_ACCESS, Reply, Request, VERSION};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION};

const HELLO: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_secs(5);

type Requests = mpsc::UnboundedReceiver<oneshot::Sender<()>>;

/// Follows the helper for as long as capture runs, also across its restarts.
pub async fn follow(session: &Session, mut requests: Requests) -> Infallible {
    loop {
        if let Err(error) = read(session, &mut requests).await {
            tracing::debug!(
                error = format!("{error:#}"),
                "No lookups from the Windows helper"
            );
        }
        // There is nothing to wait for until the helper is back. The session
        // holds a sender, so this ends with the timeout.
        let _ = timeout(RETRY, async { while requests.recv().await.is_some() {} }).await;
    }
}

async fn read(session: &Session, requests: &mut Requests) -> Result<()> {
    let (reader, mut writer) = split(connect()?);
    let mut lines = BufReader::new(reader).lines();
    write(&mut writer, &Request::Hello { version: VERSION }).await?;
    let ready = timeout(HELLO, lines.next_line()).await??;
    let ready = ready.context("The helper refused this version")?;
    ensure!(
        matches!(
            serde_json::from_str(&ready)?,
            Reply::Ready { version: VERSION }
        ),
        "Incompatible helper"
    );
    let mut waiting = VecDeque::<(u64, oneshot::Sender<()>)>::new();
    let mut last = 0;
    loop {
        tokio::select! {
            line = lines.next_line() => {
                let line = line?.context("The helper stopped")?;
                match serde_json::from_str(&line)? {
                    Reply::Lookup(lookup) => remember(session, lookup),
                    Reply::Settled { id } => {
                        while let Some((_, done)) = waiting.pop_front_if(|(asked, _)| *asked <= id) {
                            let _ = done.send(());
                        }
                    }
                    Reply::Ready { .. } => bail!("Unexpected reply of the helper"),
                }
            }
            Some(done) = requests.recv() => {
                last += 1;
                waiting.push_back((last, done));
                write(&mut writer, &Request::Settle { id: last }).await?;
            }
        }
    }
}

fn remember(session: &Session, lookup: Lookup) {
    // The ID may have a new owner by now.
    let identity = Identity::read(lookup.pid);
    if let Some(identity) = identity.filter(|id| id.key.started <= lookup.finished) {
        let hostname = lookup.hostname.trim_end_matches('.').to_ascii_lowercase();
        session
            .dns
            .remember_native(identity.key, &hostname, lookup.addresses.into_iter());
    }
}

fn connect() -> Result<NamedPipeClient> {
    let pipe = OpenOptions::new()
        .access_mode(PIPE_ACCESS)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(PIPE)
        .context("The helper is not running")?;
    let owner = crate::local::owner(&pipe)?;
    ensure!(owner == HELPER_SID, "Unexpected owner of the helper");
    // SAFETY: This is the only handle of a pipe that was opened for overlapped
    // operations.
    Ok(unsafe { NamedPipeClient::from_raw_handle(OwnedHandle::from(pipe).into_raw_handle())? })
}

async fn write(writer: &mut (impl AsyncWrite + Unpin), request: &Request) -> Result<()> {
    let mut line = serde_json::to_vec(request)?;
    line.push(b'\n');
    Ok(writer.write_all(&line).await?)
}
