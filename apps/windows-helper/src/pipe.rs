//! The named pipe that users connect to.

use anyhow::{Context, Result, ensure};
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null_mut,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf, split},
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
};
use wayline_windows_abi::{HELPER_SID, PIPE, PIPE_ACCESS, Reply, Request};
use windows_sys::Win32::{
    Foundation::{HANDLE, LocalFree},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        GetLengthSid, GetTokenInformation, RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    },
    System::{
        Pipes::ImpersonateNamedPipeClient,
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

/// Longer than any request.
const MAX_REQUEST: usize = 256;

pub struct Listener(NamedPipeServer);

impl Listener {
    pub fn bind() -> Result<Self> {
        Ok(Self(
            create(true).context("Could not create the pipe of the helper")?,
        ))
    }

    pub async fn accept(&mut self) -> Result<Client> {
        self.0.connect().await?;
        let pipe = std::mem::replace(&mut self.0, create(false)?);
        // The handle stays valid while the halves of the pipe exist.
        let handle = pipe.as_raw_handle() as usize;
        let (reader, writer) = split(pipe);
        Ok(Client {
            handle,
            reader,
            received: Vec::new(),
            writer,
        })
    }
}

/// The helper owns the pipe. The users who may open the driver can talk to it.
fn create(first: bool) -> io::Result<NamedPipeServer> {
    let users = format!("(A;;{PIPE_ACCESS:#x};;;BA)(A;;{PIPE_ACCESS:#x};;;IU)");
    let sddl = format!("O:{HELPER_SID}D:P(A;;GA;;;{HELPER_SID}){users}\0")
        .encode_utf16()
        .collect::<Vec<_>>();
    let mut descriptor = null_mut();
    // SAFETY: The SDDL string is NUL terminated and descriptor is writable.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: Tokio uses the attributes only during the call.
    let pipe = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(PIPE, (&raw mut attributes).cast())
    };
    // SAFETY: The descriptor came from the call above and has no other user.
    unsafe { LocalFree(descriptor) };
    pipe
}

pub struct Client {
    handle: usize,
    reader: ReadHalf<NamedPipeServer>,
    received: Vec<u8>,
    writer: WriteHalf<NamedPipeServer>,
}

impl Client {
    /// Safe to cancel, so it can wait in a `select!`.
    pub async fn read(&mut self) -> Result<Option<Request>> {
        loop {
            if let Some(end) = self.received.iter().position(|byte| *byte == b'\n') {
                let line = self.received.drain(..=end).collect::<Vec<_>>();
                return Ok(Some(serde_json::from_slice(&line)?));
            }
            ensure!(self.received.len() < MAX_REQUEST, "The request is too long");
            if self.reader.read_buf(&mut self.received).await? == 0 {
                return Ok(None);
            }
        }
    }

    pub async fn write(&mut self, reply: &Reply) -> Result<()> {
        let mut line = serde_json::to_vec(reply)?;
        line.push(b'\n');
        Ok(self.writer.write_all(&line).await?)
    }

    /// The SID of the user on the other end, who must have sent something.
    pub fn user(&self) -> Result<Vec<u8>> {
        let mut token = null_mut();
        // SAFETY: The handle is an open pipe. The thread takes the identity of
        // the client only for the calls in this block.
        let result = unsafe {
            if ImpersonateNamedPipeClient(self.handle as HANDLE) == 0 {
                return Err(io::Error::last_os_error()).context("Identify the client");
            }
            let result = match OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) {
                0 => Err(io::Error::last_os_error()),
                _ => Ok(OwnedHandle::from_raw_handle(token.cast())),
            };
            // Anything else would run as the client.
            assert_ne!(RevertToSelf(), 0, "Could not stop impersonating");
            result
        };
        token_user(&result.context("Read the token of the client")?)
    }
}

fn token_user(token: &OwnedHandle) -> Result<Vec<u8>> {
    // Large enough for TOKEN_USER and the longest SID, and aligned for both.
    let mut buffer = [0u64; 16];
    let mut length = 0;
    // SAFETY: The token is open and the buffer is writable for its size.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle().cast(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut length,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error()).context("Read the user of the client");
    }
    // SAFETY: The call initialized TOKEN_USER, which points to a SID in buffer.
    let sid = unsafe {
        let sid = (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize)
    };
    ensure!(!sid.is_empty(), "The client has no user");
    Ok(sid.to_vec())
}
