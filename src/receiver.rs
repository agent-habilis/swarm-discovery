use crate::{sender::MdnsMsg, socket::IP, Peer, TxtData};
use acto::{ActoCell, ActoRef, ActoRuntime};
use hickory_proto::{
    op::Message,
    rr::{DNSClass, Name, RData, RecordType},
};
use std::{collections::BTreeMap, net::IpAddr, str::FromStr, sync::Arc, time::Instant};
use thiserror::Error;
use tokio::net::UdpSocket;

/// Errors that can occur when receiving on the socket.
#[derive(Debug, Error)]
#[error("Could not receive from the socket")]
pub struct ReceiverError {
    #[from]
    source: std::io::Error,
}

pub async fn receiver(
    _ctx: ActoCell<(), impl ActoRuntime>,
    service_name: Name,
    socket: Arc<UdpSocket>,
    family: IP,
    target: ActoRef<MdnsMsg>,
) -> Result<(), ReceiverError> {
    let mut buf = [0; 1472];
    loop {
        let (len, addr) = socket
            .recv_from(&mut buf)
            .await
            .map_err(ReceiverError::from)?;
        let msg = &buf[..len];
        tracing::trace!("received {} bytes from {}", len, addr);
        if let Some(msg) = handle_msg(msg, &service_name, family) {
            target.send(msg);
        }
    }
}

fn handle_msg(buf: &[u8], service_name: &Name, family: IP) -> Option<MdnsMsg> {
    let packet = match Message::from_vec(buf) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!("error parsing mDNS packet: {}", e);
            return None;
        }
    };
    for question in &packet.queries {
        if question.query_class() != DNSClass::IN {
            tracing::trace!(
                "received mDNS query with wrong class {}",
                question.query_class()
            );
            continue;
        }
        if question.query_type() != RecordType::PTR {
            tracing::trace!(
                "received mDNS query with wrong type {}",
                question.query_type()
            );
            continue;
        }
        if question.name() != service_name {
            tracing::trace!("received mDNS query for wrong service {}", question.name());
            continue;
        }
        tracing::debug!("received mDNS query for {}", question.name());
        return Some(match family {
            IP::Ipv4 => MdnsMsg::QueryV4,
            IP::Ipv6 => MdnsMsg::QueryV6,
        });
    }

    let local = Name::from_str("local.").unwrap();

    let mut peer_ports: BTreeMap<Name, Vec<(u16, String)>> = BTreeMap::new();
    let mut peer_txt: BTreeMap<String, TxtData> = BTreeMap::new();
    for response in &packet.answers {
        if response.dns_class != DNSClass::IN {
            tracing::trace!(
                "received mDNS response with wrong class {:?}",
                response.dns_class
            );
            continue;
        }
        let name = &response.name;
        if name.base_name() != *service_name {
            tracing::trace!("received mDNS response with wrong service {}", name);
            continue;
        }
        tracing::debug!("received mDNS response for {}", name);
        let Some(peer_id_bytes) = name.iter().next() else {
            continue;
        };
        let Ok(peer_id) = std::str::from_utf8(peer_id_bytes) else {
            tracing::debug!(
                "received mDNS response with invalid peer ID {:?}",
                peer_id_bytes
            );
            continue;
        };
        match &response.data {
            RData::SRV(srv) => {
                peer_ports
                    .entry(srv.target.clone())
                    .or_default()
                    .push((srv.port, peer_id.to_string()));
            }
            RData::TXT(txt) => {
                for s in txt.txt_data.iter() {
                    let Ok(s) = std::str::from_utf8(s) else {
                        continue;
                    };
                    if s.is_empty() {
                        continue;
                    }
                    let (key, value) = match s.split_once('=') {
                        Some((key, value)) => (key, Some(value)),
                        None => (s, None),
                    };
                    let map = peer_txt.entry(peer_id.to_string()).or_default();
                    if !map.contains_key(key) {
                        map.insert(key.to_string(), value.map(ToString::to_string));
                    }
                }
            }
            _ => {
                tracing::trace!("received mDNS response with wrong data {:?}", response.data);
            }
        }
    }

    let mut peer_addrs: BTreeMap<String, Vec<(IpAddr, u16)>> = BTreeMap::new();
    for additional in &packet.additionals {
        if additional.dns_class != DNSClass::IN {
            tracing::trace!(
                "received mDNS additional with wrong class {:?}",
                additional.dns_class
            );
            continue;
        }
        let name = &additional.name;
        if name.base_name() != local {
            tracing::trace!("received mDNS additional for wrong service {}", name);
            continue;
        }
        tracing::trace!("received mDNS additional for {}", name);
        let ip: IpAddr = match &additional.data {
            RData::A(a) => a.0.into(),
            RData::AAAA(a) => a.0.into(),
            _ => {
                tracing::debug!(
                    "received mDNS additional with wrong data {:?}",
                    additional.data
                );
                continue;
            }
        };
        for (port, peer_id) in peer_ports.get(name).map(|x| &**x).unwrap_or(&[]) {
            peer_addrs
                .entry(peer_id.clone())
                .or_default()
                .push((ip, *port));
        }
    }
    let mut ret = BTreeMap::new();
    for (peer_id, mut addrs) in peer_addrs {
        addrs.sort_unstable();
        addrs.dedup();
        let txt = peer_txt.remove(&peer_id).unwrap_or_default();
        let last_seen = Instant::now();
        let peer = Peer {
            addrs,
            last_seen,
            txt,
        };
        ret.insert(peer_id, peer);
    }
    Some(MdnsMsg::Response(family, ret))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sender::make_probe;
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{rdata, Record},
    };

    #[test]
    fn an_empty_group_packet_counts_as_heard() {
        let our_service = Name::from_str("_ours._udp.local.").expect("our service");
        let other_service = Name::from_str("_other._udp.local.").expect("other service");

        // Our own no-answer probe becomes an empty Response for its family, not a Query.
        let probe_bytes = make_probe(&our_service).to_vec().expect("encode probe");
        match handle_msg(&probe_bytes, &our_service, IP::Ipv6) {
            Some(MdnsMsg::Response(IP::Ipv6, peers)) => assert!(peers.is_empty()),
            other => panic!(
                "expected empty IPv6 response for probe, got {:?}",
                other.is_some()
            ),
        }

        // A query for another service on the same multicast group also proves membership.
        let mut foreign_query = Message::new(0, MessageType::Query, OpCode::Query);
        let mut q = Query::new();
        q.set_query_class(DNSClass::IN);
        q.set_query_type(RecordType::PTR);
        q.set_name(other_service.clone());
        foreign_query.add_query(q);
        let foreign_query_bytes = foreign_query.to_vec().expect("encode foreign query");
        match handle_msg(&foreign_query_bytes, &our_service, IP::Ipv4) {
            Some(MdnsMsg::Response(IP::Ipv4, peers)) => assert!(peers.is_empty()),
            other => panic!(
                "expected empty IPv4 response for foreign query, got {:?}",
                other.is_some()
            ),
        }

        // A response for another service also counts as heard for its family.
        let mut foreign_resp = Message::new(0, MessageType::Response, OpCode::Query);
        let peer_name = Name::from_str("peer1")
            .and_then(|n| n.append_domain(&other_service))
            .expect("peer name");
        let target = Name::from_str("peer1-1.local.").expect("target");
        foreign_resp.add_answer(Record::from_rdata(
            peer_name,
            0,
            RData::SRV(rdata::SRV::new(0, 0, 1, target)),
        ));
        let foreign_resp_bytes = foreign_resp.to_vec().expect("encode foreign response");
        match handle_msg(&foreign_resp_bytes, &our_service, IP::Ipv6) {
            Some(MdnsMsg::Response(IP::Ipv6, peers)) => assert!(peers.is_empty()),
            other => panic!(
                "expected empty IPv6 response for foreign response, got {:?}",
                other.is_some()
            ),
        }

        // A malformed packet is ignored.
        assert!(handle_msg(&[0u8; 4], &our_service, IP::Ipv4).is_none());
    }
}
