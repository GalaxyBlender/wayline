use crate::Obstacle;
use block2::RcBlock;
use dispatch2::DispatchQueue;
use futures_channel::mpsc::{UnboundedSender, unbounded};
use futures_util::StreamExt;
use nsh_core::prelude::*;
use objc2::{
    AllocAnyThread, DefinedClass, available, define_class, msg_send,
    rc::Retained,
    runtime::{NSObjectProtocol, ProtocolObject},
};
use objc2_foundation::{NSArray, NSError, NSObject, NSString, ns_string};
use objc2_network_extension::{
    NETransparentProxyManager, NETunnelProviderProtocol, NEVPNError, NEVPNErrorDomain, NEVPNStatus,
};
use objc2_system_extensions::{
    OSSystemExtensionErrorCode, OSSystemExtensionManager, OSSystemExtensionProperties,
    OSSystemExtensionReplacementAction, OSSystemExtensionRequest, OSSystemExtensionRequestDelegate,
    OSSystemExtensionRequestResult,
};
use std::{cell::RefCell, time::Duration};

/// Keep in sync with `libs/platform/macos/extension/Info.plist`.
const EXTENSION: &str = "dev.wayline.app.capture";
const START: Duration = Duration::from_millis(100);
const START_ATTEMPTS: usize = 100;

enum Event {
    Approval,
    Done(Result<(), Obstacle>),
}

type Events = UnboundedSender<Event>;

thread_local! {
    // The request only refers to its delegate, and the app has to keep the
    // manager for its connection. Both belong to the main thread.
    static DELEGATE: RefCell<Option<Retained<Delegate>>> = const { RefCell::new(None) };
    static MANAGER: RefCell<Option<Retained<NETransparentProxyManager>>> =
        const { RefCell::new(None) };
}

pub async fn enable(approval: Callback<()>) -> Result<(), Obstacle> {
    if !available!(macos = 15.0) {
        return Err(Obstacle::System);
    }
    let (events, mut progress) = unbounded();
    run_on_main_thread(move || activate(events))
        .await
        .map_err(|_| Obstacle::Failed)?;
    loop {
        match progress.next().await {
            Some(Event::Approval) => approval.post(()),
            Some(Event::Done(result)) => break result?,
            None => return Err(Obstacle::Failed),
        }
    }
    for _ in 0..START_ATTEMPTS {
        if matches!(run_on_main_thread(status).await, Ok(NEVPNStatus::Connected)) {
            return Ok(());
        }
        timer(START).await;
    }
    Err(Obstacle::Failed)
}

fn activate(events: Events) {
    let delegate = Delegate::new(events);
    // SAFETY: The delegate implements the protocol, and lives in DELEGATE
    // until the next request.
    unsafe {
        let request = OSSystemExtensionRequest::activationRequestForExtension_queue(
            &NSString::from_str(EXTENSION),
            DispatchQueue::main(),
        );
        request.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        DELEGATE.set(Some(delegate));
        OSSystemExtensionManager::sharedManager().submitRequest(&request);
    }
}

define_class!(
    // SAFETY: NSObject has no requirements for subclasses, and this one has
    // no Drop.
    #[unsafe(super(NSObject))]
    #[ivars = Events]
    struct Delegate;

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Delegate {}

    // SAFETY: The signatures are those of the protocol.
    unsafe impl OSSystemExtensionRequestDelegate for Delegate {
        #[unsafe(method(request:actionForReplacingExtension:withExtension:))]
        fn replace(
            &self,
            _: &OSSystemExtensionRequest,
            _: &OSSystemExtensionProperties,
            _: &OSSystemExtensionProperties,
        ) -> OSSystemExtensionReplacementAction {
            OSSystemExtensionReplacementAction::Replace
        }

        #[unsafe(method(requestNeedsUserApproval:))]
        fn needs_approval(&self, _: &OSSystemExtensionRequest) {
            self.report(Event::Approval);
        }

        #[unsafe(method(request:didFinishWithResult:))]
        fn finished(&self, _: &OSSystemExtensionRequest, result: OSSystemExtensionRequestResult) {
            if result == OSSystemExtensionRequestResult::Completed {
                configure(self.ivars().clone());
            } else {
                self.report(Event::Done(Err(Obstacle::Restart)));
            }
        }

        #[unsafe(method(request:didFailWithError:))]
        fn failed(&self, _: &OSSystemExtensionRequest, error: &NSError) {
            log::error!("Could not activate the network extension: {error}");
            let obstacle = match OSSystemExtensionErrorCode(error.code()) {
                OSSystemExtensionErrorCode::UnsupportedParentBundleLocation => Obstacle::Location,
                OSSystemExtensionErrorCode::ForbiddenBySystemPolicy
                | OSSystemExtensionErrorCode::RequestCanceled
                | OSSystemExtensionErrorCode::AuthorizationRequired => Obstacle::Denied,
                _ => Obstacle::Failed,
            };
            self.report(Event::Done(Err(obstacle)));
        }
    }
);

impl Delegate {
    fn new(events: Events) -> Retained<Self> {
        let this = Self::alloc().set_ivars(events);
        // SAFETY: The initializer of NSObject has this signature.
        unsafe { msg_send![super(this), init] }
    }

    fn report(&self, event: Event) {
        let _ = self.ivars().unbounded_send(event);
    }
}

/// Saves the proxy configuration that runs the extension, and starts it. The
/// system asks the user the first time.
fn configure(events: Events) {
    let loaded = RcBlock::new(
        move |managers: *mut NSArray<NETransparentProxyManager>, error: *mut NSError| {
            if let Err(obstacle) = check(error) {
                let _ = events.unbounded_send(Event::Done(Err(obstacle)));
                return;
            }
            // SAFETY: Without an error, the argument is a valid array or null.
            let saved = unsafe { managers.as_ref() }.and_then(|managers| managers.firstObject());
            // SAFETY: This runs on the main thread, which these calls expect.
            unsafe {
                let manager =
                    saved.unwrap_or_else(|| msg_send![NETransparentProxyManager::alloc(), init]);
                let protocol = NETunnelProviderProtocol::new();
                protocol.setProviderBundleIdentifier(Some(&NSString::from_str(EXTENSION)));
                protocol.setServerAddress(Some(ns_string!("WayLine")));
                manager.setProtocolConfiguration(Some(&protocol));
                manager.setLocalizedDescription(Some(ns_string!("WayLine")));
                manager.setEnabled(true);
                save(manager, events.clone());
            }
        },
    );
    // SAFETY: The block has the expected signature.
    unsafe { NETransparentProxyManager::loadAllFromPreferencesWithCompletionHandler(&loaded) };
}

fn save(manager: Retained<NETransparentProxyManager>, events: Events) {
    let saved = RcBlock::new({
        let manager = manager.clone();
        move |error: *mut NSError| {
            if let Err(obstacle) = check(error) {
                let _ = events.unbounded_send(Event::Done(Err(obstacle)));
                return;
            }
            // A new configuration only starts after it was loaded again.
            let loaded = RcBlock::new({
                let manager = manager.clone();
                let events = events.clone();
                move |error: *mut NSError| {
                    let result = check(error).and_then(|()| start(&manager));
                    MANAGER.set(Some(manager.clone()));
                    let _ = events.unbounded_send(Event::Done(result));
                }
            });
            // SAFETY: The block has the expected signature.
            unsafe { manager.loadFromPreferencesWithCompletionHandler(&loaded) };
        }
    });
    // SAFETY: The block has the expected signature.
    unsafe { manager.saveToPreferencesWithCompletionHandler(Some(&saved)) };
}

fn start(manager: &NETransparentProxyManager) -> Result<(), Obstacle> {
    // SAFETY: The manager was loaded, as the connection requires.
    unsafe {
        let connection = manager.connection();
        if connection.status() == NEVPNStatus::Connected {
            return Ok(());
        }
        connection.startVPNTunnelAndReturnError().map_err(|error| {
            log::error!("Could not start the network extension: {error}");
            Obstacle::Failed
        })
    }
}

fn status() -> NEVPNStatus {
    MANAGER.with_borrow(|manager| match manager {
        // SAFETY: The manager was loaded, as the connection requires.
        Some(manager) => unsafe { manager.connection().status() },
        None => NEVPNStatus::Invalid,
    })
}

fn check(error: *mut NSError) -> Result<(), Obstacle> {
    // SAFETY: The system passes a valid error or null.
    let Some(error) = (unsafe { error.as_ref() }) else {
        return Ok(());
    };
    log::error!("Could not configure the network extension: {error}");
    // SAFETY: This is a constant of the framework.
    let refused = &*error.domain() == unsafe { NEVPNErrorDomain }
        && error.code() == NEVPNError::ConfigurationReadWriteFailed.0;
    Err(if refused {
        // The user said no to the new configuration.
        Obstacle::Denied
    } else {
        Obstacle::Failed
    })
}
