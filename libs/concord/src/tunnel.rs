//! Packet I/O only. The host owns interface configuration and routes.
use concord_common::{BoxStream, FlowKey, Tasks, UdpReply};
use concord_tun::{FlowSink, IpStack, NetStack, StackOptions};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::sync::mpsc;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

pub use concord_platform::{
    InterfaceInfo, NativePlatform, Platform, bind_to_interface, default_interface,
    parse_resolv_conf,
};
pub use concord_tun::{Device, Prefix, TunDevice, TunOptions};

pub struct Reply {
    sender: Arc<dyn UdpReply>,
    from: concord_common::Address,
}

impl Reply {
    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        self.sender.write_back(data, &self.from).await
    }
}

pub enum Payload {
    Tcp(BoxStream),
    Udp(Vec<u8>, Reply),
}

pub struct Flow {
    pub source: SocketAddr,
    pub target: SocketAddr,
    pub payload: Payload,
}

struct Sink(mpsc::Sender<Flow>);

impl FlowSink for Sink {
    fn tcp(&self, flow: FlowKey, stream: BoxStream) {
        let _ = self.0.try_send(Flow {
            source: flow.src,
            target: flow.dst,
            payload: Payload::Tcp(stream),
        });
    }
    fn udp(&self, flow: FlowKey, payload: &[u8], reply: &Arc<dyn UdpReply>) {
        if let Ok(permit) = self.0.try_reserve() {
            permit.send(Flow {
                source: flow.src,
                target: flow.dst,
                payload: Payload::Udp(
                    payload.to_vec(),
                    Reply {
                        sender: reply.clone(),
                        from: concord_common::Address::Socket(flow.dst),
                    },
                ),
            });
        }
    }
}

pub async fn run(device: impl Device, mtu: usize, sender: mpsc::Sender<Flow>) -> io::Result<()> {
    if !(1280..=65535).contains(&mtu) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let stop = CancellationToken::new();
    let _cancel = stop.clone().drop_guard();
    let mut options = StackOptions::new(Tasks::current(TaskTracker::new(), stop.clone()));
    options.mtu = mtu;
    options.disable_icmp_forwarding = true;
    NetStack::new(options)
        .run(device, Arc::new(Sink(sender)), stop)
        .await
}
