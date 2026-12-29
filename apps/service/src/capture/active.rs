//! A connection while it is being relayed.

use super::{
    routing::Captured,
    traffic::{Connection, Traffic},
};
use crate::upstream::Selection;
use std::{sync::Arc, sync::atomic::Ordering::Relaxed};
use wayline_policy::{Decision, Protocol, Route};

impl Traffic {
    pub(super) fn begin(
        &self,
        captured: &Captured,
        decision: Decision,
        selection: Option<Selection>,
        protocol: Protocol,
    ) -> Active<'_> {
        let identity = captured.identity.as_ref();
        let flow = Active {
            traffic: self,
            entry: Connection {
                selection,
                id: self.next.fetch_add(1, Relaxed) + 1,
                process: identity.map_or("", |id| id.application()).to_owned(),
                executable: identity.and_then(|id| id.executable.clone()),
                pid: captured.pid,
                target: captured.target,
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
