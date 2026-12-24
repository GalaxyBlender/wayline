//! A connection while it is being relayed.

use super::traffic::{Connection, Traffic};
use std::{net::SocketAddr, sync::Arc, sync::atomic::Ordering::Relaxed};
use wayline_policy::{Decision, Protocol, Route};

impl Traffic {
    pub(super) fn begin(
        &self,
        process: String,
        executable: Option<String>,
        pid: u32,
        target: SocketAddr,
        decision: Decision,
        protocol: Protocol,
    ) -> Active<'_> {
        let flow = Active {
            traffic: self,
            entry: Connection {
                id: self.next.fetch_add(1, Relaxed) + 1,
                process,
                executable,
                pid,
                target,
                protocol,
                decision,
                status: "connecting",
                error: None,
                sent: Arc::default(),
                received: Arc::default(),
            },
        };
        flow.publish();
        flow
    }
}

pub(super) struct Active<'a> {
    pub(super) traffic: &'a Traffic,
    pub(super) entry: Connection,
}

impl Active<'_> {
    pub(super) fn blocked(&mut self) -> bool {
        if matches!(self.entry.decision.route, Route::Block) {
            self.entry.status = "blocked";
            return true;
        }
        false
    }

    pub(super) fn open(&mut self) {
        self.entry.status = "open";
        self.publish();
    }

    pub(super) fn fail(&mut self, error: &anyhow::Error) {
        self.entry.status = "failed";
        self.entry.error = Some(format!("{error:#}"));
    }

    fn publish(&self) {
        self.traffic
            .log
            .lock()
            .expect("traffic lock")
            .live
            .insert(self.entry.id, self.entry.clone());
    }
}

impl Drop for Active<'_> {
    fn drop(&mut self) {
        if matches!(self.entry.status, "open" | "connecting") {
            self.entry.status = "cancelled";
        }
        let mut log = self.traffic.log.lock().expect("traffic lock");
        log.live.remove(&self.entry.id);
        log.history.push_front(self.entry.clone());
        log.history.truncate(200);
    }
}
