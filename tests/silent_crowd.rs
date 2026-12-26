//! A healthy node beside a program that sends queries and records and never stays silent, as a node does that no
//! longer receives. The healthy node hears enough records after each query, so by the rule of the swarm it stays silent.

use std::{
    net::{IpAddr, Ipv4Addr, UdpSocket},
    str::FromStr,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{rdata, DNSClass, Name, RData, Record, RecordType},
};
use swarm_discovery::{Discoverer, DropGuard, IpClass};
use tokio::runtime::Runtime;

const GROUP: (Ipv4Addr, u16) = (Ipv4Addr::new(224, 0, 0, 251), 5353);

/// A service that no other program on the network takes part in.
fn own_service(test: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970")
        .subsec_nanos();
    format!("{test}{}x{nanos}", std::process::id())
}

/// A program that sends a query and the records of `ids` nodes every `period`, and never listens.
struct Crowd {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Crowd {
    fn start(service: &str, ids: usize, period: Duration) -> Self {
        let service = Name::from_str(&format!("_{service}._udp.local.")).expect("a service name");
        let mut query = Message::new(0, MessageType::Query, OpCode::Query);
        let mut question = Query::query(service.clone(), RecordType::PTR);
        question.set_query_class(DNSClass::IN);
        query.add_query(question);
        let query = query.to_vec().expect("a query");
        let records: Vec<Vec<u8>> = (0..ids)
            .collect::<Vec<_>>()
            .chunks(10)
            .map(|chunk| records_of(chunk, &service))
            .collect();

        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = thread::spawn(move || {
            let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("a socket");
            while !stopped.load(Ordering::Relaxed) {
                for packet in std::iter::once(&query).chain(&records) {
                    socket.send_to(packet, GROUP).expect("a multicast route");
                }
                thread::sleep(period);
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Crowd {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            thread.join().ok();
        }
    }
}

fn records_of(ids: &[usize], service: &Name) -> Vec<u8> {
    let mut message = Message::new(0, MessageType::Response, OpCode::Query);
    for id in ids {
        let name = Name::from_str(&format!("crowd{id}"))
            .and_then(|name| name.append_domain(service))
            .expect("a node name");
        let target = Name::from_str(&format!("crowd{id}-1.local.")).expect("a host name");
        let service = rdata::SRV::new(0, 0, 1, target.clone());
        message.add_answer(Record::from_rdata(name, 0, RData::SRV(service)));
        let address = rdata::A(Ipv4Addr::new(192, 0, 2, 1));
        message.add_additional(Record::from_rdata(target, 0, RData::A(address)));
    }
    message.to_vec().expect("the records")
}

/// A node that reports each peer that it hears with an address.
fn node(
    runtime: &Runtime,
    service: &str,
    id: &str,
    cadence: Duration,
) -> (DropGuard, mpsc::Receiver<String>) {
    let (sender, heard) = mpsc::channel();
    let guard = Discoverer::new_interactive(service.to_owned(), id.to_owned())
        .with_ip_class(IpClass::V4Only)
        .with_cadence(cadence)
        .with_callback(move |peer, record| {
            if !record.addrs().is_empty() {
                sender.send(peer.to_owned()).ok();
            }
        })
        .spawn(runtime.handle())
        .expect("the node starts");
    (guard, heard)
}

fn hears(heard: &mpsc::Receiver<String>, id: &str, within: Duration) -> bool {
    let end = std::time::Instant::now() + within;
    while let Ok(peer) =
        heard.recv_timeout(end.saturating_duration_since(std::time::Instant::now()))
    {
        if peer == id {
            return true;
        }
    }
    false
}

fn address() -> Vec<IpAddr> {
    vec![IpAddr::from([192, 0, 2, 2])]
}

/// The addresses of a node often come a moment after its start. Then it knows the crowd already, so it draws a long
/// wait before it answers, and the crowd makes it silent each time.
#[test]
fn a_new_address_is_heard_at_once() {
    let runtime = Runtime::new().expect("a runtime");
    let service = own_service("new");
    let cadence = Duration::from_millis(700);
    let _crowd = Crowd::start(&service, 400, Duration::from_millis(100));
    let (_reader, heard) = node(&runtime, &service, "reader", cadence);
    let (writer, _) = node(&runtime, &service, "writer", cadence);
    // Wait so the writer has heard the crowd and knows its size before it gets its address.
    thread::sleep(Duration::from_secs(3));

    writer.add(1, address());

    assert!(
        hears(&heard, "writer", Duration::from_secs(5)),
        "the new address of the writer was not heard within 5 s"
    );
}

/// A node that starts late never heard the announcements of an older one. The older one answers in the end, whatever
/// the crowd does.
#[test]
fn an_old_record_is_heard_by_a_new_node() {
    let runtime = Runtime::new().expect("a runtime");
    let service = own_service("old");
    // With this cadence 1 record after a query is enough for silence, and 41 nodes are heard once in 4 s each.
    let cadence = Duration::from_millis(100);
    let _crowd = Crowd::start(&service, 40, Duration::from_millis(20));
    let (writer, _) = node(&runtime, &service, "writer", cadence);
    // Wait so the writer has heard the crowd and knows its size before it gets its address.
    thread::sleep(Duration::from_secs(1));
    writer.add(1, address());
    // Wait so both initial announcements (at 20 ms and 1 s later) finish before the reader starts.
    thread::sleep(Duration::from_secs(3));

    let (_reader, heard) = node(&runtime, &service, "reader", cadence);

    assert!(
        hears(&heard, "writer", Duration::from_secs(16)),
        "the record of the older node was not heard within 16 s"
    );
}
