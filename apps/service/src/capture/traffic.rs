//! Live and recent connections, as clients see them.

use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};
use wayline_policy::{Decision, Protocol, Route};

#[derive(Clone, Serialize)]
pub struct Connection {
    pub(super) selection: Option<crate::upstream::Selection>,
    pub(super) id: u64,
    pub(super) process: String,
    pub(super) executable: Option<String>,
    pub(super) pid: u32,
    pub(super) target: SocketAddr,
    pub(super) protocol: Protocol,
    pub(super) decision: Decision,
    pub(super) status: &'static str,
    pub(super) error: Option<String>,
    #[serde(serialize_with = "serialize_counter")]
    pub(super) sent: Arc<AtomicU64>,
    #[serde(serialize_with = "serialize_counter")]
    pub(super) received: Arc<AtomicU64>,
}

fn serialize_counter<S: serde::Serializer>(
    counter: &AtomicU64,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(counter.load(Relaxed))
}

#[derive(Default)]
pub(super) struct Log {
    pub(super) live: BTreeMap<u64, Connection>,
    pub(super) history: VecDeque<Connection>,
}

#[derive(Default)]
pub struct Traffic {
    pub(super) log: Mutex<Log>,
    pub(super) next: AtomicU64,
    pub(super) rejected: AtomicU64,
    pub(super) proxy_bytes: AtomicU64,
}

impl Traffic {
    pub fn summary(&self) -> serde_json::Value {
        let log = self.log.lock().expect("traffic lock");
        serde_json::json!({
            "active_connections": log.live.len(),
            "active_proxied": log.live.values().filter(|flow| matches!(flow.decision.route, Route::Proxy { .. })).count(),
            "proxy_bytes": self.proxy_bytes.load(Relaxed),
            "uncorrelated": self.rejected.load(Relaxed),
        })
    }

    pub fn connections(&self) -> Vec<Connection> {
        let log = self.log.lock().expect("traffic lock");
        log.live
            .values()
            .rev()
            .chain(log.history.iter())
            .cloned()
            .collect()
    }

    pub fn clear(&self) {
        self.log.lock().expect("traffic lock").history.clear();
    }

    pub fn active(&self) -> Vec<Connection> {
        self.log
            .lock()
            .expect("traffic lock")
            .live
            .values()
            .rev()
            .filter(|row| !matches!(row.decision.route, Route::Block))
            .cloned()
            .collect()
    }

    pub fn history(&self) -> Vec<Connection> {
        self.log
            .lock()
            .expect("traffic lock")
            .history
            .iter()
            .cloned()
            .collect()
    }
}
