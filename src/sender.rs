use crate::{
    guardian,
    socket::{Mode, Sockets, IP},
    updater, Discoverer, Peer,
};
use acto::{AcTokioRuntime, ActoCell, ActoInput, ActoRef};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{
        rdata::{self, TXT},
        DNSClass, Name, RData, Record, RecordType,
    },
};
use rand::{rng, RngExt};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    str::FromStr,
    time::{Duration, Instant},
};

const RESPONSE_DELAY: Duration = Duration::from_millis(100);

/// How often a new or changed record is announced without a query (RFC 6762, section 8.3).
const ANNOUNCEMENTS: u32 = 2;

/// The shortest time between two announcements of one node (RFC 6762, section 8.3).
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(1);

/// A node answers in 1 of `max(1, swarm_size / cutoff)` rounds when the others follow the same rules, and the others
/// drop it after [`updater::GRACE_PERIODS`] times that period. After `SILENT_PERIODS` times that period (or sooner
/// when one full round must stay in reserve before the drop time) it answers in any case: some node may not follow
/// the rules, for example a node that hears nothing and so never stays silent.
const SILENT_PERIODS: u32 = 2;

/// A node hears its own queries. After so many queries in a row with nothing heard, it is no longer in the
/// multicast group: a change of the network ends the membership, and the socket gives no error.
const DEAF_QUERIES: u32 = 3;

/// Several changes of a record that come together are announced once.
const ANNOUNCE_DELAY: Duration = Duration::from_millis(20);

pub enum MdnsMsg {
    QueryV4,
    QueryV6,
    Response(IP, BTreeMap<String, Peer>),
    Timeout(usize),
    SizeUpdate(usize),
    Update(guardian::Input),
    Announce,
}

/// Tracks consecutive outgoing queries sent on one address family with nothing heard back on it.
#[derive(Default)]
struct FamilyHealth {
    unheard_queries: u32,
}

impl FamilyHealth {
    fn heard(&mut self) {
        self.unheard_queries = 0;
    }

    fn query_sent(&mut self) {
        self.unheard_queries = self.unheard_queries.saturating_add(1);
    }

    fn is_deaf(&self) -> bool {
        self.unheard_queries >= DEAF_QUERIES
    }

    fn reset(&mut self) {
        self.unheard_queries = 0;
    }
}

/// Announces the record of this node when it is new or changed. A node that only answers queries is
/// not heard for a long time in a large swarm: it stays silent when enough others answered.
#[derive(Default)]
struct Announcer {
    left: u32,
    last: Option<Instant>,
    /// Whether an announcement task is already scheduled to fire.
    pending: bool,
}

impl Announcer {
    /// The record is new or changed: announce it [`ANNOUNCEMENTS`] times.
    fn restart(&mut self, me: ActoRef<MdnsMsg>) {
        self.left = ANNOUNCEMENTS;
        if !self.pending {
            self.schedule(me);
        }
    }

    fn schedule(&mut self, me: ActoRef<MdnsMsg>) {
        self.pending = true;
        let since_last = self.last.map(|last| last.elapsed());
        let delay = since_last
            .map_or(Duration::ZERO, |since| {
                ANNOUNCE_INTERVAL.saturating_sub(since)
            })
            .max(ANNOUNCE_DELAY);
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            while !me.send(MdnsMsg::Announce) && !me.is_gone() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
    }

    async fn announce(
        &mut self,
        response: Option<&Message>,
        sockets: &Sockets,
        me: ActoRef<MdnsMsg>,
    ) {
        self.pending = false;
        let Some(response) = response.filter(|_| self.left > 0) else {
            return;
        };
        sockets.send_msg(response, Mode::All).await;
        self.last = Some(Instant::now());
        self.left -= 1;
        if self.left > 0 {
            self.schedule(me);
        }
    }
}

pub async fn sender(
    mut ctx: ActoCell<MdnsMsg, AcTokioRuntime>,
    sockets: Sockets,
    updater: ActoRef<updater::Input>,
    mut discoverer: Discoverer,
    service_name: Name,
) {
    let tau = discoverer.tau;
    let phi = discoverer.phi;
    let cutoff = ((tau.as_secs_f32() * phi).ceil() as u32).max(1);

    let query = make_query(&service_name);
    let mut response = make_response(&discoverer, &service_name);

    let mut timeout_count = 0;

    updater.send(updater::Input::SizeSubscription(
        ctx.me().contramap(MdnsMsg::SizeUpdate),
    ));

    let mut swarm_size = 1;
    let mut extra_delay = Duration::ZERO;
    let mut has_responded = false;
    let mut announcer = Announcer::default();
    announcer.restart(ctx.me());
    let mut last_answer = Instant::now();
    let mut health_v4 = FamilyHealth::default();
    let mut health_v6 = FamilyHealth::default();

    loop {
        let me = ctx.me();
        let timeout = tokio::spawn(async move {
            // grow the interval from which the randomized part is draw
            // with the swarm size to keep the number of duplicates low
            let interval = query_wait_interval(tau, cutoff, swarm_size);
            let millionth = rng().random_range(0..1_000_000);
            let delay = tau + interval / 1_000_000 * millionth;
            tracing::debug!(?delay, "waiting for query");
            tokio::time::sleep(delay).await;
            me.send(MdnsMsg::Timeout(timeout_count));
        });

        let mode = loop {
            if let ActoInput::Message(msg) = ctx.recv().await {
                match msg {
                    MdnsMsg::QueryV4 => {
                        health_v4.heard();
                        timeout.abort();
                        break Mode::V4;
                    }
                    MdnsMsg::QueryV6 => {
                        health_v6.heard();
                        timeout.abort();
                        break Mode::V6;
                    }
                    MdnsMsg::Response(family, resp) => {
                        match family {
                            IP::Ipv4 => health_v4.heard(),
                            IP::Ipv6 => health_v6.heard(),
                        }
                        updater.send(updater::Input::Peers(resp));
                    }
                    MdnsMsg::Timeout(count) if count == timeout_count => {
                        if health_v4.is_deaf() {
                            health_v4.reset();
                            sockets.join_again(IP::Ipv4);
                        }
                        if health_v6.is_deaf() {
                            health_v6.reset();
                            sockets.join_again(IP::Ipv6);
                        }
                        let sent = sockets.send_msg(&query, Mode::Any).await;
                        if sent.v4 {
                            health_v4.query_sent();
                        }
                        if sent.v6 {
                            health_v6.query_sent();
                        }
                        break Mode::Any;
                    }
                    MdnsMsg::Timeout(_) => {}
                    MdnsMsg::SizeUpdate(size) => {
                        swarm_size = size;
                    }
                    MdnsMsg::Update(msg) => {
                        response = update_response(&mut discoverer, &service_name, msg);
                        announcer.restart(ctx.me());
                    }
                    MdnsMsg::Announce => {
                        let me = ctx.me();
                        announcer.announce(response.as_ref(), &sockets, me).await;
                    }
                }
            } else {
                return;
            }
        };

        timeout_count += 1;

        let me = ctx.me();
        // for fairness: if we have sent and the swarm is large, delay some more
        if has_responded {
            extra_delay = RESPONSE_DELAY * (swarm_size as u32 / cutoff).min(10);
        } else {
            extra_delay = extra_delay.checked_sub(RESPONSE_DELAY).unwrap_or_default();
        }
        let timeout = tokio::spawn(async move {
            // grow the interval from which the randomized part is draw
            // with the swarm size to keep the number of duplicates low
            // goal is "cutoff within 100ms"
            let interval = RESPONSE_DELAY * swarm_size as u32 / cutoff;
            let millionth = rng().random_range(0..1_000_000);
            let mut delay = interval / 1_000_000 * millionth;
            delay += extra_delay;
            tracing::debug!(?delay, "waiting to respond");
            tokio::time::sleep(delay).await;
            me.send(MdnsMsg::Timeout(timeout_count));
        });

        let mut response_count = 0;
        has_responded = false;
        loop {
            if let ActoInput::Message(msg) = ctx.recv().await {
                match msg {
                    MdnsMsg::Response(family, resp) => {
                        match family {
                            IP::Ipv4 => health_v4.heard(),
                            IP::Ipv6 => health_v6.heard(),
                        }
                        response_count += resp.len() as u32;
                        updater.send(updater::Input::Peers(resp));
                        if response_count >= cutoff
                            && last_answer.elapsed() < silence_limit(tau, cutoff, swarm_size)
                        {
                            timeout.abort();
                            break;
                        }
                    }
                    MdnsMsg::Timeout(count) if count == timeout_count => {
                        if let Some(response) = &response {
                            sockets.send_msg(response, mode).await;
                            last_answer = Instant::now();
                            has_responded = true;
                        }
                        break;
                    }
                    MdnsMsg::SizeUpdate(size) => {
                        swarm_size = size;
                    }
                    MdnsMsg::Update(msg) => {
                        response = update_response(&mut discoverer, &service_name, msg);
                        announcer.restart(ctx.me());
                    }
                    MdnsMsg::Announce => {
                        let me = ctx.me();
                        announcer.announce(response.as_ref(), &sockets, me).await;
                    }
                    MdnsMsg::QueryV4 => health_v4.heard(),
                    MdnsMsg::QueryV6 => health_v6.heard(),
                    MdnsMsg::Timeout(_) => {}
                }
            }
        }

        timeout_count += 1;
    }
}

fn make_query(service_name: &Name) -> Message {
    let mut msg = Message::new(0, MessageType::Query, OpCode::Query);
    let mut query = Query::new();
    query.set_query_class(DNSClass::IN);
    query.set_query_type(RecordType::PTR);
    query.set_name(service_name.clone());
    msg.add_query(query);
    msg
}

fn make_response(discoverer: &Discoverer, service_name: &Name) -> Option<Message> {
    if let Some(peer) = discoverer.peers.get(&discoverer.peer_id) {
        let mut msg = Message::new(0, MessageType::Response, OpCode::Query);
        msg.metadata.authoritative = true;

        let my_srv_name = Name::from_str(&discoverer.peer_id)
            .expect("PeerId was checked in spawn()")
            .append_domain(service_name)
            .expect("was checked in spawn()");

        let mut srv_map = BTreeMap::new();
        for (ip, port) in &peer.addrs {
            srv_map.entry(*port).or_insert_with(Vec::new).push(*ip);
        }

        for (port, addrs) in srv_map {
            let target = Name::from_str(&format!("{}-{}.local.", discoverer.peer_id, port))
                .expect("PeerId was checked in spawn()");
            msg.add_answer(Record::from_rdata(
                my_srv_name.clone(),
                0,
                RData::SRV(rdata::SRV::new(0, 0, port, target.clone())),
            ));
            for addr in addrs {
                match addr {
                    IpAddr::V4(addr) => {
                        msg.add_additional(Record::from_rdata(
                            target.clone(),
                            0,
                            RData::A(rdata::A::from(addr)),
                        ));
                    }
                    IpAddr::V6(addr) => {
                        msg.add_additional(Record::from_rdata(
                            target.clone(),
                            0,
                            RData::AAAA(rdata::AAAA::from(addr)),
                        ));
                    }
                }
            }
        }
        if !peer.txt.is_empty() {
            let parts = peer
                .txt
                .iter()
                .filter_map(|(k, v)| {
                    if k.is_empty() {
                        None
                    } else {
                        Some(match v {
                            None => k.to_string(),
                            Some(v) => format!("{k}={v}"),
                        })
                    }
                })
                .collect();
            let rdata = TXT::new(parts);
            let record = Record::from_rdata(my_srv_name, 0, RData::TXT(rdata));
            msg.add_answer(record);
        }
        Some(msg)
    } else {
        tracing::info!("no addresses for peer, not announcing");
        None
    }
}

fn update_response(
    discoverer: &mut Discoverer,
    service_name: &Name,
    msg: guardian::Input,
) -> Option<Message> {
    match msg {
        guardian::Input::RemoveAll => {
            discoverer.peers.remove(&discoverer.peer_id);
            make_response(discoverer, service_name)
        }
        guardian::Input::RemovePort(port) => {
            if let Some(peers) = discoverer.peers.get_mut(&discoverer.peer_id) {
                peers.addrs.retain(|(_, p)| *p != port);
            }
            make_response(discoverer, service_name)
        }
        guardian::Input::RemoveAddr(addr) => {
            if let Some(peers) = discoverer.peers.get_mut(&discoverer.peer_id) {
                peers.addrs.retain(|(a, _)| *a != addr);
            }
            make_response(discoverer, service_name)
        }
        guardian::Input::AddAddr(port, addrs) => {
            let peer = discoverer
                .peers
                .entry(discoverer.peer_id.clone())
                .or_insert_with(Peer::new);
            for addr in addrs {
                peer.addrs.push((addr, port));
                peer.addrs.sort_unstable();
                peer.addrs.dedup();
            }
            make_response(discoverer, service_name)
        }
        guardian::Input::SetTxt(key, value) => {
            let peer = discoverer
                .peers
                .entry(discoverer.peer_id.clone())
                .or_insert_with(Peer::new);
            peer.txt.insert(key, value);
            make_response(discoverer, service_name)
        }
        guardian::Input::RemoveTxt(key) => {
            if let Some(peer) = discoverer.peers.get_mut(&discoverer.peer_id) {
                let _ = peer.txt.remove(&key);
                make_response(discoverer, service_name)
            } else {
                None
            }
        }
        guardian::Input::AddInterface(_addr) => {
            // Interface changes don't affect the response content
            None
        }
        guardian::Input::RemoveInterface(_addr) => {
            // Interface changes don't affect the response content
            None
        }
    }
}

/// Upper bound of the randomized part of the query wait.
///
/// Keeps the divisor of 10 for `cutoff <= 10` and scales down with `cutoff` above 10 so one query
/// round stays shorter than the peer grace period (`GRACE_PERIODS * tau * swarm / cutoff`).
fn query_wait_interval(tau: Duration, cutoff: u32, swarm_size: usize) -> Duration {
    let swarm = u32::try_from(swarm_size).unwrap_or(u32::MAX);
    tau.saturating_mul(swarm) / cutoff.max(10)
}

/// Longest time from the end of one silent round until this node answers in the next.
fn longest_round(tau: Duration, cutoff: u32, swarm_size: usize) -> Duration {
    let cutoff = cutoff.max(1);
    let swarm = u32::try_from(swarm_size).unwrap_or(u32::MAX);
    let max_query_wait = tau.saturating_add(query_wait_interval(tau, cutoff, swarm_size));
    let max_response_wait = RESPONSE_DELAY.saturating_mul(swarm) / cutoff;
    let max_extra_delay = RESPONSE_DELAY.saturating_mul((swarm / cutoff).min(10));
    max_query_wait
        .saturating_add(max_response_wait)
        .saturating_add(max_extra_delay)
}

/// Longest time this node may stay silent before it must answer in the next round.
fn silence_limit(tau: Duration, cutoff: u32, swarm_size: usize) -> Duration {
    let cutoff = cutoff.max(1);
    let swarm = u32::try_from(swarm_size).unwrap_or(u32::MAX).max(cutoff);
    let grace = updater::per_peer_grace_period(tau, cutoff, swarm_size);
    let target = tau.saturating_mul(SILENT_PERIODS).saturating_mul(swarm) / cutoff;
    target.min(grace.saturating_sub(longest_round(tau, cutoff, swarm_size)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silence_limit_leaves_one_round_before_peer_drop() {
        let profiles = [
            (
                "interactive (0.7 s, cutoff 2)",
                Duration::from_millis(700),
                2u32,
            ),
            ("default (10 s, cutoff 10)", Duration::from_secs(10), 10u32),
            (
                "high rate interactive (0.7 s, cutoff 40)",
                Duration::from_millis(700),
                40u32,
            ),
            (
                "high rate (10 s, cutoff 50)",
                Duration::from_secs(10),
                50u32,
            ),
        ];
        let mut failures = Vec::new();
        for (name, tau, cutoff) in profiles {
            let mut late_40 = Vec::new();
            let mut late_400 = Vec::new();
            let mut collapsed = Vec::new();
            for swarm_size in 1..=400usize {
                let limit = silence_limit(tau, cutoff, swarm_size);
                let round = longest_round(tau, cutoff, swarm_size);
                let drop_time = updater::per_peer_grace_period(tau, cutoff, swarm_size);
                if limit + round > drop_time {
                    if swarm_size <= 40 {
                        late_40.push(swarm_size);
                    }
                    late_400.push(swarm_size);
                }
                if limit.is_zero() {
                    collapsed.push(swarm_size);
                }
            }
            if !late_400.is_empty() || !collapsed.is_empty() {
                failures.push(format!(
                    "{name}: late 1..=40 ({}) {:?}; late 1..=400 ({}); collapsed to zero ({}) first {:?}",
                    late_40.len(),
                    late_40,
                    late_400.len(),
                    collapsed.len(),
                    collapsed.first()
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "silence_limit bounds failed:\n{}",
            failures.join("\n")
        );
    }
}
