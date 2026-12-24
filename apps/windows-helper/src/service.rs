//! The life of the helper as a Windows service.

use crate::{
    pipe::{Client, Listener},
    trace::{Event, Trace},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashMap,
    ffi::OsString,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{
    sync::{Notify, Semaphore, broadcast::error::RecvError},
    task::JoinSet,
    time::timeout,
};
use wayline_windows_abi::{Reply, Request, VERSION};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};
use windows_sys::Win32::Foundation::ERROR_SERVICE_SPECIFIC_ERROR;

pub const NAME: &str = "WayLineHelper";
/// More than the sessions of a machine that several people use at once.
const MAX_CLIENTS: usize = 64;
/// Nobody can take the places of the other users.
const MAX_CLIENTS_OF_USER: usize = 8;
const HELLO: Duration = Duration::from_secs(5);

define_windows_service!(service_main, run_service);

pub fn start() -> Result<()> {
    service_dispatcher::start(NAME, service_main).context("Run this program as a Windows service")
}

fn run_service(_: Vec<OsString>) {
    let stop = Arc::new(Notify::new());
    let handler = {
        let stop = stop.clone();
        move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                stop.notify_one();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let Ok(service) = service_control_handler::register(NAME, handler) else {
        return;
    };
    let report = |state, exit_code| {
        service.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        })
    };
    let result = serve(&stop, || {
        report(ServiceState::Running, 0).context("Report the service as running")
    });
    let exit_code = result.err().map_or(0, |error| {
        crate::windows_error(&error).unwrap_or(ERROR_SERVICE_SPECIFIC_ERROR)
    });
    let _ = report(ServiceState::Stopped, exit_code);
}

#[tokio::main(flavor = "current_thread")]
async fn serve(stop: &Notify, ready: impl FnOnce() -> Result<()>) -> Result<()> {
    let mut listener = Listener::bind()?;
    ready()?;
    // Windows only traces lookups while someone listens.
    let mut current = Weak::<Trace>::new();
    let mut clients = JoinSet::new();
    let users = Arc::<Users>::default();
    loop {
        let client = tokio::select! {
            () = stop.notified() => return Ok(()),
            _ = clients.join_next(), if !clients.is_empty() => continue,
            client = listener.accept(), if clients.len() < MAX_CLIENTS => client?,
        };
        let trace = match current.upgrade() {
            Some(trace) => trace,
            None => {
                let trace = Arc::new(Trace::start()?);
                current = Arc::downgrade(&trace);
                trace
            }
        };
        clients.spawn(follow(client, trace, users.clone()));
    }
}

/// The places that each user, identified by a SID, may take.
type Users = Mutex<HashMap<Vec<u8>, Arc<Semaphore>>>;

/// Reports the lookups of one user until the client leaves.
async fn follow(mut client: Client, trace: Arc<Trace>, users: Arc<Users>) -> Result<()> {
    let hello = timeout(HELLO, client.read()).await??;
    ensure!(
        matches!(hello, Some(Request::Hello { version: VERSION })),
        "Incompatible client"
    );
    let user = client.user()?;
    let places = users
        .lock()
        .expect("users of the helper")
        .entry(user.clone())
        .or_insert_with(|| Arc::new(Semaphore::new(MAX_CLIENTS_OF_USER)))
        .clone();
    let _place = places
        .try_acquire()
        .context("Too many clients of one user")?;
    let mut events = trace.subscribe();
    let marker = trace.marker();
    client.write(&Reply::Ready { version: VERSION }).await?;
    loop {
        tokio::select! {
            request = client.read() => match request? {
                Some(Request::Settle { id }) => trace.mark(marker, id)?,
                _ => return Ok(()),
            },
            event = events.recv() => match event {
                Ok(Event::Lookup { user: owner, lookup }) if owner == user => {
                    client.write(&Reply::Lookup(lookup)).await?;
                }
                Ok(Event::Mark { marker: owner, id }) if owner == marker => {
                    client.write(&Reply::Settled { id }).await?;
                }
                // The client doesn't wait forever for a mark that got lost.
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return Ok(()),
            },
        }
    }
}
