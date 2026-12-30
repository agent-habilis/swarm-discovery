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

/// A node hears its own probes. After so many probes in a row with nothing heard on an address
/// family, it is no longer in that multicast group: a change of the network ends the membership,
/// and the socket gives no error.
const DEAF_PROBES: u32 = 3;

/// Number of query rounds of silence on an address family before sending a membership probe.
const PROBE_INTERVAL_ROUNDS: u32 = 5;

/// Upper bound on the backoff interval between probe cycles when a family stays deaf while sends
/// succeed: a backed-off cycle waits at least 30 s, or 5 rounds (`PROBE_INTERVAL_ROUNDS * tau`)
/// if that is longer (for example 50 s plus jitter at the 10 s default cadence). Keeps
/// steady-state probe traffic low (8..12 probes/min measured at 0.7 s interactive cadence) while
/// bounding recovery delay to about 32 s at the 0.7 s interactive cadence, and 1 backed-off wait
/// in general, if a silent blackhole outage clears.
const MAX_PROBE_INTERVAL: Duration = Duration::from_secs(30);

/// Several changes of a record that come together are announced once.
const ANNOUNCE_DELAY: Duration = Duration::from_millis(20);

// a TTL of 0 is an mDNS "goodbye" packet per RFC 6762 §10.1 - it tells a
// strictly RFC-compliant receiver (e.g. apple's mDNSResponder, which
// backs `NWBrowser` on macOS/iOS, and android's `NsdManager`) to
// immediately remove/flush the record, NOT that it exists. every record
// this crate previously announced (PTR/SRV/TXT/A/AAAA) used a literal
// `0` TTL, meaning a strict receiver was told to delete every single
// announcement on arrival - this crate's own receiver (which just
// matches on content, ignoring TTL semantics entirely) never noticed,
// but it made every announcement invisible to the OS's Bonjour
// browse/discovery apis on macOS/iOS/android. 120 seconds is the
// conventional Bonjour/DNS-SD default for SRV/TXT/A/PTR records. In a
// small swarm a live node answers much more often than that. In a large
// swarm a node can be silent for longer than 120 seconds (see
// `silence_limit`), so a strict receiver can drop its records until its
// next answer. This crate's own receiver ignores the TTL.
const ANNOUNCE_TTL_SECS: u32 = 120;

pub enum MdnsMsg {
    QueryV4,
    QueryV6,
    Response(IP, BTreeMap<String, Peer>),
    Probe(IP),
    Timeout(usize),
    SizeUpdate(usize),
    Update(guardian::Input),
    Announce,
}

/// Tracks multicast health and probe backoff on one address family.
struct FamilyHealth {
    unheard_probes: u32,
    failed_refreshes: u32,
    last_activity: Instant,
}

impl FamilyHealth {
    fn new() -> Self {
        Self {
            unheard_probes: 0,
            failed_refreshes: 0,
            last_activity: Instant::now(),
        }
    }

    /// Clears unheard probes and backoff and restarts the quiet wait.
    ///
    /// Called when a packet is heard on the family or when a probe send fails, so an outage
    /// returns to the base probe interval instead of staying pinned to the backed-off cap.
    fn reset(&mut self) {
        self.unheard_probes = 0;
        self.failed_refreshes = 0;
        self.last_activity = Instant::now();
    }

    fn probe_sent(&mut self) {
        self.unheard_probes = self.unheard_probes.saturating_add(1);
    }

    fn is_deaf(&self) -> bool {
        self.unheard_probes >= DEAF_PROBES
    }

    fn refreshed(&mut self) {
        self.unheard_probes = 0;
        self.failed_refreshes = self.failed_refreshes.saturating_add(1);
        self.last_activity = Instant::now();
    }

    fn probe_interval(&self, base: Duration) -> Duration {
        let cap = MAX_PROBE_INTERVAL.max(base);
        let shift = self.failed_refreshes.min(16);
        base.saturating_mul(1u32 << shift).min(cap)
    }
}

/// Monitors one address family by sending a no-answer probe when the family has been silent for
/// [`PROBE_INTERVAL_ROUNDS`] rounds, refreshing the multicast group after [`DEAF_PROBES`] probes
/// that each waited one round with no packet heard, and backing off exponentially if the family
/// remains deaf while sends succeed.
struct FamilyProber {
    family: IP,
    tau: Duration,
    health: FamilyHealth,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for FamilyProber {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl FamilyProber {
    fn new(family: IP, tau: Duration, me: ActoRef<MdnsMsg>) -> Self {
        let mut prober = Self {
            family,
            tau,
            health: FamilyHealth::new(),
            task: None,
        };
        let delay = prober.quiet_wait_with_jitter(Duration::ZERO);
        prober.schedule(me, delay);
        prober
    }

    fn heard(&mut self, me: ActoRef<MdnsMsg>) {
        let was_backed_off = self.health.failed_refreshes > 0;
        self.health.reset();
        if was_backed_off {
            let delay = self.quiet_wait_with_jitter(Duration::ZERO);
            self.schedule(me, delay);
        }
    }

    fn base_interval(&self) -> Duration {
        self.tau.saturating_mul(PROBE_INTERVAL_ROUNDS)
    }

    fn quiet_wait_with_jitter(&self, elapsed: Duration) -> Duration {
        let interval = self.health.probe_interval(self.base_interval());
        let remaining = interval.saturating_sub(elapsed);
        let jitter = self.tau / 1_000_000 * rng().random_range(0..1_000_000u32);
        remaining.saturating_add(jitter)
    }

    fn schedule(&mut self, me: ActoRef<MdnsMsg>, delay: Duration) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let family = self.family;
        self.task = Some(tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            while !me.send(MdnsMsg::Probe(family)) && !me.is_gone() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }));
    }

    async fn on_tick(&mut self, probe: &Message, sockets: &Sockets, me: ActoRef<MdnsMsg>) {
        if self.health.is_deaf() {
            sockets.join_again(self.family);
            if sockets.send_probe(probe, self.family).await {
                self.health.refreshed();
            } else {
                self.health.reset();
            }
            let delay = self.quiet_wait_with_jitter(Duration::ZERO);
            self.schedule(me, delay);
            return;
        }

        if self.health.unheard_probes == 0 {
            let elapsed = self.health.last_activity.elapsed();
            let interval = self.health.probe_interval(self.base_interval());
            if elapsed < interval {
                let delay = self.quiet_wait_with_jitter(elapsed);
                self.schedule(me, delay);
                return;
            }
        }

        if !sockets.send_probe(probe, self.family).await {
            self.health.reset();
            let delay = self.quiet_wait_with_jitter(Duration::ZERO);
            self.schedule(me, delay);
            return;
        }

        self.health.probe_sent();
        self.schedule(me, self.tau);
    }
}

struct Probers {
    v4: Option<FamilyProber>,
    v6: Option<FamilyProber>,
}

impl Probers {
    fn new(sockets: &Sockets, tau: Duration, me: ActoRef<MdnsMsg>) -> Self {
        Self {
            v4: sockets
                .v4()
                .map(|_| FamilyProber::new(IP::Ipv4, tau, me.clone())),
            v6: sockets.v6().map(|_| FamilyProber::new(IP::Ipv6, tau, me)),
        }
    }

    fn heard(&mut self, family: IP, me: ActoRef<MdnsMsg>) {
        match family {
            IP::Ipv4 => {
                if let Some(p) = &mut self.v4 {
                    p.heard(me);
                }
            }
            IP::Ipv6 => {
                if let Some(p) = &mut self.v6 {
                    p.heard(me);
                }
            }
        }
    }

    async fn on_tick(
        &mut self,
        family: IP,
        probe: &Message,
        sockets: &Sockets,
        me: ActoRef<MdnsMsg>,
    ) {
        match family {
            IP::Ipv4 => {
                if let Some(p) = &mut self.v4 {
                    p.on_tick(probe, sockets, me).await;
                }
            }
            IP::Ipv6 => {
                if let Some(p) = &mut self.v6 {
                    p.on_tick(probe, sockets, me).await;
                }
            }
        }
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
        // Records from `make_response` cannot fail `Message::to_vec()` (names are validated at
        // spawn, TXT entries are capped at 255 bytes by `validate_txt_attribute`, and oversized
        // record lists truncate instead of erroring in `hickory_proto`), so `Sent::default()` here
        // reflects a socket send failure rather than an unencodable record.
        let sent = sockets.send_msg(response, Mode::All).await;
        self.last = Some(Instant::now());
        if sent.v4 || sent.v6 {
            self.left -= 1;
        }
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
    let probe = make_probe(&service_name);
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
    let mut probers = Probers::new(&sockets, tau, ctx.me());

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
                        probers.heard(IP::Ipv4, ctx.me());
                        timeout.abort();
                        break Mode::V4;
                    }
                    MdnsMsg::QueryV6 => {
                        probers.heard(IP::Ipv6, ctx.me());
                        timeout.abort();
                        break Mode::V6;
                    }
                    MdnsMsg::Response(family, resp) => {
                        probers.heard(family, ctx.me());
                        if !resp.is_empty() {
                            updater.send(updater::Input::Peers(resp));
                        }
                    }
                    MdnsMsg::Probe(family) => {
                        probers.on_tick(family, &probe, &sockets, ctx.me()).await;
                    }
                    MdnsMsg::Timeout(count) if count == timeout_count => {
                        sockets.send_msg(&query, Mode::Any).await;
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
                        probers.heard(family, ctx.me());
                        if !resp.is_empty() {
                            response_count += resp.len() as u32;
                            updater.send(updater::Input::Peers(resp));
                            if response_count >= cutoff
                                && last_answer.elapsed() < silence_limit(tau, cutoff, swarm_size)
                            {
                                timeout.abort();
                                break;
                            }
                        }
                    }
                    MdnsMsg::Probe(family) => {
                        probers.on_tick(family, &probe, &sockets, ctx.me()).await;
                    }
                    MdnsMsg::Timeout(count) if count == timeout_count => {
                        if let Some(response) = &response {
                            let sent = sockets.send_msg(response, mode).await;
                            if sent.v4 || sent.v6 {
                                last_answer = Instant::now();
                                has_responded = true;
                            }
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
                    MdnsMsg::QueryV4 => probers.heard(IP::Ipv4, ctx.me()),
                    MdnsMsg::QueryV6 => probers.heard(IP::Ipv6, ctx.me()),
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

/// Builds a multicast probe packet that no node of this library answers.
///
/// `receiver::handle_msg` only responds to `PTR` queries; any other valid mDNS packet on the
/// group becomes an empty `MdnsMsg::Response` that marks the address family as heard. If another
/// mDNS implementation ever replies to it, that reply is also counted as heard without starting a
/// response round.
pub(crate) fn make_probe(service_name: &Name) -> Message {
    let mut msg = Message::new(0, MessageType::Query, OpCode::Query);
    let mut query = Query::new();
    query.set_query_class(DNSClass::IN);
    query.set_query_type(RecordType::NULL);
    query.set_name(service_name.clone());
    msg.add_query(query);
    msg
}

fn make_response(discoverer: &Discoverer, service_name: &Name) -> Option<Message> {
    // With no address there is no SRV record, so a PTR record would point at nothing.
    let own = discoverer.peers.get(&discoverer.peer_id);
    if let Some(peer) = own.filter(|peer| !peer.addrs.is_empty()) {
        let mut msg = Message::new(0, MessageType::Response, OpCode::Query);
        msg.metadata.authoritative = true;

        let my_srv_name = Name::from_str(&discoverer.peer_id)
            .expect("PeerId was checked in spawn()")
            .append_domain(service_name)
            .expect("was checked in spawn()");

        // a standard DNS-SD/RFC 6763 service-type enumeration needs a PTR
        // record under the plain service type (e.g. `_foo._udp.local.`)
        // pointing at each instance's own name - this is the only record
        // that lets a browser with no specific instance name in hand
        // discover "what instances exist" for this service type at all.
        // without it, OS-level Bonjour/mDNS-SD browse APIs that strictly
        // follow the spec (notably Apple's `NWBrowser` on macOS/iOS, and
        // Android's `NsdManager`) never see anything announced by this
        // crate, even though its own receiver (which matches SRV/TXT
        // records directly, with no PTR dependency) discovers peers using
        // this same crate just fine.
        msg.add_answer(Record::from_rdata(
            service_name.clone(),
            ANNOUNCE_TTL_SECS,
            RData::PTR(rdata::PTR(my_srv_name.clone())),
        ));

        let mut srv_map = BTreeMap::new();
        for (ip, port) in &peer.addrs {
            srv_map.entry(*port).or_insert_with(Vec::new).push(*ip);
        }

        for (port, addrs) in srv_map {
            let target = Name::from_str(&format!("{}-{}.local.", discoverer.peer_id, port))
                .expect("PeerId was checked in spawn()");
            msg.add_answer(Record::from_rdata(
                my_srv_name.clone(),
                ANNOUNCE_TTL_SECS,
                RData::SRV(rdata::SRV::new(0, 0, port, target.clone())),
            ));
            for addr in addrs {
                match addr {
                    IpAddr::V4(addr) => {
                        msg.add_additional(Record::from_rdata(
                            target.clone(),
                            ANNOUNCE_TTL_SECS,
                            RData::A(rdata::A::from(addr)),
                        ));
                    }
                    IpAddr::V6(addr) => {
                        msg.add_additional(Record::from_rdata(
                            target.clone(),
                            ANNOUNCE_TTL_SECS,
                            RData::AAAA(rdata::AAAA::from(addr)),
                        ));
                    }
                }
            }
        }
        // RFC 6763 section 6: each instance has a TXT record. With no attribute it holds 1
        // empty string, not 0 strings (section 6.1).
        let mut parts: Vec<Vec<u8>> = peer
            .txt
            .iter()
            .filter(|(k, _)| !k.is_empty())
            .map(|(k, v)| match v {
                None => k.clone().into_bytes(),
                Some(v) => format!("{k}={v}").into_bytes(),
            })
            .collect();
        if parts.is_empty() {
            parts.push(Vec::new());
        }
        match TXT::try_new(parts.into_iter()) {
            Ok(txt) => {
                let record = Record::from_rdata(my_srv_name, ANNOUNCE_TTL_SECS, RData::TXT(txt));
                msg.add_answer(record);
            }
            // Only if all attributes together are longer than a record can be.
            Err(err) => tracing::warn!("TXT record not sent: {err}"),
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

    #[test]
    fn silence_limit_boundary_around_200ms() {
        // Above 200 ms, silence_limit stays positive and leaves one full round before grace expires
        // across all practical cutoffs and swarm sizes.
        let above = Duration::from_millis(201);
        for cutoff in 1..=100u32 {
            for swarm_size in 1..=2000usize {
                let limit = silence_limit(above, cutoff, swarm_size);
                let round = longest_round(above, cutoff, swarm_size);
                let grace = updater::per_peer_grace_period(above, cutoff, swarm_size);
                assert!(
                    !limit.is_zero(),
                    "tau=201 ms collapsed at cutoff={cutoff}, swarm_size={swarm_size}"
                );
                assert!(
                    limit + round <= grace,
                    "tau=201 ms exceeded grace at cutoff={cutoff}, swarm_size={swarm_size}"
                );
            }
        }

        // At 200 ms with r = 1 and cutoff >= 10, longest_round equals the grace period (600 ms).
        let at_200 = Duration::from_millis(200);
        assert_eq!(longest_round(at_200, 10, 10), Duration::from_millis(600));
        assert_eq!(
            updater::per_peer_grace_period(at_200, 10, 10),
            Duration::from_millis(600)
        );
        assert_eq!(silence_limit(at_200, 10, 10), Duration::ZERO);

        // Below 200 ms (e.g. tau = 100 ms, cutoff = 40, swarm_size = 400), longest_round (3.1 s)
        // exceeds the peer grace period (3.0 s) and silence_limit saturates to zero.
        let sub_200 = Duration::from_millis(100);
        assert_eq!(longest_round(sub_200, 40, 400), Duration::from_millis(3100));
        assert_eq!(
            updater::per_peer_grace_period(sub_200, 40, 400),
            Duration::from_millis(3000)
        );
        assert_eq!(silence_limit(sub_200, 40, 400), Duration::ZERO);
    }

    #[test]
    fn probe_backoff_doubles_after_failed_refreshes_and_resets_on_heard() {
        let base = Duration::from_millis(3500);
        let mut health = FamilyHealth::new();
        assert_eq!(health.probe_interval(base), Duration::from_millis(3500));

        let expected_ms = [7_000, 14_000, 28_000, 30_000];
        for ms in expected_ms {
            for _ in 0..DEAF_PROBES {
                health.probe_sent();
            }
            assert!(health.is_deaf());
            health.refreshed();
            assert!(!health.is_deaf());
            assert_eq!(health.probe_interval(base), Duration::from_millis(ms));
        }

        // Further failed refreshes stay capped without overflow.
        for _ in 0..20 {
            health.refreshed();
        }
        assert_eq!(health.probe_interval(base), MAX_PROBE_INTERVAL);

        // Resetting clears unheard probes and backoff immediately.
        health.probe_sent();
        health.reset();
        assert_eq!(health.unheard_probes, 0);
        assert_eq!(health.failed_refreshes, 0);
        assert_eq!(health.probe_interval(base), base);

        // A base interval larger than MAX_PROBE_INTERVAL is never shrunk.
        let large_base = Duration::from_secs(600);
        assert_eq!(health.probe_interval(large_base), large_base);
    }

    fn spawn_probe_sink() -> (
        acto::AcTokio,
        ActoRef<MdnsMsg>,
        tokio::sync::mpsc::UnboundedReceiver<IP>,
    ) {
        use acto::ActoRuntime;
        let runtime = acto::AcTokio::from_handle("probe-test", tokio::runtime::Handle::current());
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let actor = runtime.spawn_actor(
            "sink",
            move |mut ctx: ActoCell<MdnsMsg, AcTokioRuntime>| async move {
                while let ActoInput::Message(msg) = ctx.recv().await {
                    if let MdnsMsg::Probe(family) = msg {
                        let _ = tx.send(family);
                    }
                }
            },
        );
        (runtime, actor.me, rx)
    }

    #[tokio::test]
    async fn deaf_rejoin_waits_full_tau_after_each_of_n_probes() {
        let (_rt, me, mut rx) = spawn_probe_sink();
        let sockets = Sockets::from_parts_for_test(
            Some(crate::socket::socket_v4(None).expect("v4 socket")),
            None,
            Vec::new(),
        );
        let service_name = Name::from_str("_clockdeaf._udp.local.").expect("service");
        let probe = make_probe(&service_name);
        let tau = Duration::from_millis(100);
        let mut prober = FamilyProber::new(IP::Ipv4, tau, me.clone());

        // Wait for the initial quiet wait (5 * tau + jitter) to fire probe 1.
        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("probe 1 tick")
            .expect("sink alive");
        assert_eq!(first, IP::Ipv4);
        let t_probe1 = Instant::now();
        prober.on_tick(&probe, &sockets, me.clone()).await;
        assert_eq!(prober.health.unheard_probes, 1);
        assert_eq!(sockets.refresh_count(IP::Ipv4), 0);

        // Probes 2..=DEAF_PROBES each fire after tau without refreshing prematurely.
        for expected in 2..=DEAF_PROBES {
            let tick = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("probe tick")
                .expect("sink alive");
            assert_eq!(tick, IP::Ipv4);
            prober.on_tick(&probe, &sockets, me.clone()).await;
            assert_eq!(prober.health.unheard_probes, expected);
            assert_eq!(
                sockets.refresh_count(IP::Ipv4),
                0,
                "probe {expected} must wait a full tau before refresh"
            );
        }

        // The refresh tick must not fire until a full DEAF_PROBES * tau has elapsed since probe 1.
        let refresh_tick = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("refresh tick")
            .expect("sink alive");
        assert_eq!(refresh_tick, IP::Ipv4);
        let waited = t_probe1.elapsed();
        assert!(
            waited >= tau * DEAF_PROBES - Duration::from_millis(10),
            "refresh fired too early after {waited:?}, expected at least {:?}",
            tau * DEAF_PROBES
        );
        prober.on_tick(&probe, &sockets, me).await;
        assert_eq!(sockets.refresh_count(IP::Ipv4), 1);
        assert_eq!(prober.health.unheard_probes, 0);
    }

    #[tokio::test]
    async fn send_failures_during_outage_do_not_grow_backoff() {
        let (_rt, me, mut rx) = spawn_probe_sink();
        // An IPv4 socket rejects IPv6 multicast destinations on every OS, simulating an outage.
        let failing_v6 = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind v4");
        let sockets = Sockets::from_parts_for_test(None, Some((failing_v6, 0)), Vec::new());
        let service_name = Name::from_str("_outage._udp.local.").expect("service");
        let probe = make_probe(&service_name);
        let tau = Duration::from_millis(20);
        let mut prober = FamilyProber::new(IP::Ipv6, tau, me.clone());

        // Simulate 10 consecutive failed probe cycles across a multi-minute outage.
        for _ in 0..10 {
            let family = tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .expect("outage check stayed within base quiet interval")
                .expect("sink alive");
            assert_eq!(family, IP::Ipv6);
            prober.on_tick(&probe, &sockets, me.clone()).await;
        }
        assert_eq!(prober.health.failed_refreshes, 0);
        assert_eq!(
            prober.health.probe_interval(prober.base_interval()),
            tau * PROBE_INTERVAL_ROUNDS
        );
        assert_eq!(sockets.refresh_count(IP::Ipv6), 0);
    }

    #[tokio::test]
    async fn heard_while_backed_off_cancels_long_sleep_and_restores_base_cadence() {
        let (_rt, me, mut rx) = spawn_probe_sink();
        let tau = Duration::from_millis(30);
        let mut prober = FamilyProber::new(IP::Ipv4, tau, me.clone());
        for _ in 0..8 {
            prober.health.refreshed();
        }
        assert_eq!(
            prober.health.probe_interval(prober.base_interval()),
            MAX_PROBE_INTERVAL
        );
        let long_delay = prober.quiet_wait_with_jitter(Duration::ZERO);
        prober.schedule(me.clone(), long_delay);

        // Hearing a packet while sleeping in 30 s backoff cancels the long timer immediately.
        prober.heard(me);
        assert_eq!(prober.health.failed_refreshes, 0);

        let tick = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("heard() while backed off must cancel the 30 s timer and restore base cadence")
            .expect("sink alive");
        assert_eq!(tick, IP::Ipv4);
    }

    #[tokio::test]
    async fn send_failure_after_backoff_restores_base_cadence() {
        let (_rt, me, mut rx) = spawn_probe_sink();
        // An IPv4 socket rejects IPv6 multicast destinations on every OS.
        let failing_v6 = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind v4");
        let sockets = Sockets::from_parts_for_test(None, Some((failing_v6, 0)), Vec::new());
        let service_name = Name::from_str("_backofffail._udp.local.").expect("service");
        let probe = make_probe(&service_name);
        let tau = Duration::from_millis(50);
        let mut prober = FamilyProber::new(IP::Ipv6, tau, me.clone());

        // Path 1: a send failure on a normal probe tick after backoff reached 30 s.
        for _ in 0..8 {
            prober.health.refreshed();
        }
        assert_eq!(
            prober.health.probe_interval(prober.base_interval()),
            MAX_PROBE_INTERVAL
        );
        prober.health.probe_sent();
        while rx.try_recv().is_ok() {}
        let t0 = Instant::now();
        prober.on_tick(&probe, &sockets, me.clone()).await;
        assert_eq!(prober.health.failed_refreshes, 0);
        assert_eq!(prober.health.unheard_probes, 0);
        assert_eq!(
            prober.health.probe_interval(prober.base_interval()),
            tau * PROBE_INTERVAL_ROUNDS
        );
        let tick = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("normal probe failure must restore base cadence instead of 30 s backoff")
            .expect("sink alive");
        assert_eq!(tick, IP::Ipv6);
        let waited = t0.elapsed();
        assert!(
            waited <= tau * (PROBE_INTERVAL_ROUNDS + 1) + Duration::from_millis(250),
            "next tick arrived too late after {waited:?}"
        );

        // Path 2: a send failure on a deaf refresh tick after backoff reached 30 s.
        for _ in 0..8 {
            prober.health.refreshed();
        }
        assert_eq!(
            prober.health.probe_interval(prober.base_interval()),
            MAX_PROBE_INTERVAL
        );
        for _ in 0..DEAF_PROBES {
            prober.health.probe_sent();
        }
        assert!(prober.health.is_deaf());
        while rx.try_recv().is_ok() {}
        let t1 = Instant::now();
        prober.on_tick(&probe, &sockets, me).await;
        assert_eq!(prober.health.failed_refreshes, 0);
        assert_eq!(prober.health.unheard_probes, 0);
        assert_eq!(
            prober.health.probe_interval(prober.base_interval()),
            tau * PROBE_INTERVAL_ROUNDS
        );
        let tick = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("refresh probe failure must restore base cadence instead of 30 s backoff")
            .expect("sink alive");
        assert_eq!(tick, IP::Ipv6);
        let waited = t1.elapsed();
        assert!(
            waited <= tau * (PROBE_INTERVAL_ROUNDS + 1) + Duration::from_millis(250),
            "next tick arrived too late after {waited:?}"
        );
    }

    fn spawn_announce_sink() -> (
        acto::AcTokio,
        ActoRef<MdnsMsg>,
        tokio::sync::mpsc::UnboundedReceiver<()>,
    ) {
        use acto::ActoRuntime;
        let runtime =
            acto::AcTokio::from_handle("announce-test", tokio::runtime::Handle::current());
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let actor = runtime.spawn_actor(
            "sink",
            move |mut ctx: ActoCell<MdnsMsg, AcTokioRuntime>| async move {
                while let ActoInput::Message(msg) = ctx.recv().await {
                    if matches!(msg, MdnsMsg::Announce) {
                        let _ = tx.send(());
                    }
                }
            },
        );
        (runtime, actor.me, rx)
    }

    #[tokio::test]
    async fn announcer_retries_at_announce_interval_when_sends_fail_then_finishes_on_recovery() {
        let (_rt, me, mut rx) = spawn_announce_sink();
        let failing_v6 = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind v4");
        let failing_sockets = Sockets::from_parts_for_test(None, Some((failing_v6, 0)), Vec::new());
        let working_sockets = Sockets::from_parts_for_test(
            Some(crate::socket::socket_v4(None).expect("v4 socket")),
            None,
            vec![std::net::Ipv4Addr::LOCALHOST],
        );

        let service_name = Name::from_str("_annfail._udp.local.").expect("service");
        let discoverer = Discoverer::new("annfail".to_owned(), "peer1".to_owned())
            .with_addrs(1, [IpAddr::from([192, 0, 2, 1])]);
        let response = make_response(&discoverer, &service_name).expect("response message");

        let mut announcer = Announcer::default();
        announcer.restart(me.clone());

        // Phase 1: 5 s of failed sends must pace at ANNOUNCE_INTERVAL (<= 6 tries) and keep left untouched.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut failed_tries = 0usize;
        while let Ok(Some(())) = tokio::time::timeout_at(deadline, rx.recv()).await {
            announcer
                .announce(Some(&response), &failing_sockets, me.clone())
                .await;
            failed_tries += 1;
        }
        assert!(
            (4..=6).contains(&failed_tries),
            "expected 4..=6 paced retries during 5 s of failed sends, got {failed_tries}"
        );
        assert_eq!(
            announcer.left, ANNOUNCEMENTS,
            "failed sends must not decrement remaining announcements"
        );

        // Phase 2: once sends succeed, emit ANNOUNCEMENTS=2 packets ~1 s apart and stop.
        let mut sent_times = Vec::new();
        for _ in 0..ANNOUNCEMENTS {
            tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("announcement tick after recovery")
                .expect("sink alive");
            announcer
                .announce(Some(&response), &working_sockets, me.clone())
                .await;
            sent_times.push(Instant::now());
        }
        assert_eq!(announcer.left, 0);
        let gap = sent_times[1].saturating_duration_since(sent_times[0]);
        assert!(
            gap >= ANNOUNCE_INTERVAL - Duration::from_millis(50),
            "second announcement fired too early after {gap:?}"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(1200), rx.recv())
                .await
                .is_err(),
            "announcer must stop scheduling once all announcements have been sent"
        );
    }

    #[tokio::test]
    async fn failed_forced_response_does_not_reset_answer_state() {
        use acto::ActoRuntime;
        use std::collections::HashMap;
        use std::net::Ipv4Addr;

        // tau = 700 ms, phi = 4.0 -> cutoff = 3; swarm_size = 9 -> ratio = 3:
        // silence_limit = 4200 ms, response interval = 300 ms, extra_delay (if has_responded) = 300 ms,
        // and minimum query wait = tau = 700 ms.
        let tau = Duration::from_millis(700);
        let phi = 4.0f32;
        let cutoff = 3usize;
        let swarm_size = 9usize;
        let limit = silence_limit(tau, cutoff as u32, swarm_size);
        assert_eq!(limit, Duration::from_millis(4200));

        let service = format!("failresp{}", std::process::id());
        let service_name = Name::from_str(&format!("_{service}._udp.local.")).expect("service");
        let runtime =
            acto::AcTokio::from_handle("fail-resp-test", tokio::runtime::Handle::current());
        let updater_ref = runtime
            .spawn_actor(
                "updater-sink",
                |mut ctx: ActoCell<updater::Input, AcTokioRuntime>| async move {
                    while let ActoInput::Message(_) = ctx.recv().await {}
                },
            )
            .me;

        let count = 8usize;
        let mut senders = Vec::with_capacity(count);
        let mut expected_peers = Vec::with_capacity(count);
        for i in 0..count {
            let peer_id = format!("self{i}");
            expected_peers.push(peer_id.clone());
            let failing_v6 = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind v4");
            let sockets = Sockets::from_parts_for_test(
                Some(crate::socket::socket_v4(None).expect("v4 socket")),
                Some((failing_v6, 0)),
                vec![Ipv4Addr::LOCALHOST],
            );
            let discoverer = Discoverer::new(service.clone(), peer_id)
                .with_cadence(tau)
                .with_response_rate(phi)
                .with_addrs(1, [IpAddr::from([192, 0, 2, 1])]);
            let upd = updater_ref.clone();
            let sn = service_name.clone();
            let actor = runtime.spawn_actor(&format!("sender-{i}"), move |ctx| {
                sender(ctx, sockets, upd, discoverer, sn)
            });
            actor.me.send(MdnsMsg::SizeUpdate(swarm_size));
            senders.push(actor);
        }

        let crowd = || -> BTreeMap<String, Peer> {
            (0..cutoff)
                .map(|j| (format!("crowd{j}"), Peer::new()))
                .collect()
        };

        // Keep all actors suppressed via failing-V6 queries until just past silence_limit.
        let start = Instant::now();
        while start.elapsed() < limit - Duration::from_millis(200) {
            for s in &senders {
                s.me.send(MdnsMsg::QueryV6);
                s.me.send(MdnsMsg::Response(IP::Ipv4, crowd()));
            }
            tokio::time::sleep(Duration::from_millis(350)).await;
        }
        let target_past_limit = start + limit + Duration::from_millis(150);
        if let Some(rem) = target_past_limit.checked_duration_since(Instant::now()) {
            tokio::time::sleep(rem).await;
        }

        let listener = crate::socket::socket_v4(None).expect("listener v4");
        let _ = listener.join_multicast_v4(crate::socket::MDNS_IPV4, Ipv4Addr::LOCALHOST);

        // Trigger a forced response on V6 (which fails on every actor).
        for s in &senders {
            s.me.send(MdnsMsg::QueryV6);
            s.me.send(MdnsMsg::Response(IP::Ipv4, crowd()));
        }
        // Wait > max response wait (300 ms) so every failed send has finished,
        // and < min query wait (tau = 700 ms) so no actor starts its own Mode::Any query.
        tokio::time::sleep(Duration::from_millis(450)).await;

        let mut buf = [0u8; 1500];
        while listener.try_recv_from(&mut buf).is_ok() {}

        // Trigger a V4 round with >= cutoff peer responses: every actor must still answer
        // (last_answer was not reset) and without extra_delay (has_responded was not set).
        let t_v4 = Instant::now();
        for s in &senders {
            s.me.send(MdnsMsg::QueryV4);
            s.me.send(MdnsMsg::Response(IP::Ipv4, crowd()));
        }

        let mut latencies: HashMap<String, Duration> = HashMap::new();
        // Shorter than min query wait (tau = 700 ms) so suppressed actors cannot start their own
        // Mode::Any query before the window closes, while giving both fixed ([0, 300 ms)) and
        // extra_delay ([300, 600 ms)) responses time to arrive.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(650);
        while latencies.len() < count {
            let Ok(Ok((len, _))) =
                tokio::time::timeout_at(deadline, listener.recv_from(&mut buf)).await
            else {
                break;
            };
            let Ok(packet) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            for answer in &packet.answers {
                if answer.name.base_name() == service_name {
                    if let Some(label) = answer.name.iter().next() {
                        if let Ok(peer) = std::str::from_utf8(label) {
                            if expected_peers.iter().any(|p| p == peer) {
                                latencies
                                    .entry(peer.to_owned())
                                    .or_insert_with(|| t_v4.elapsed());
                            }
                        }
                    }
                }
            }
        }

        assert_eq!(
            latencies.len(),
            count,
            "failed forced response must not reset last_answer; only {}/{count} actors answered on the next round",
            latencies.len()
        );
        let min_latency = latencies.values().copied().min().expect("non-empty");
        assert!(
            min_latency < Duration::from_millis(280),
            "failed forced response must not set has_responded (extra_delay = 300 ms); min latency was {min_latency:?}"
        );
    }

    fn service() -> Name {
        Name::from_str("_svc._udp.local.").expect("service name")
    }

    fn test_ip() -> IpAddr {
        IpAddr::from([192, 0, 2, 1])
    }

    /// The message as a receiver reads it.
    fn over_the_wire(msg: &Message) -> Message {
        Message::from_vec(&msg.to_vec().expect("encodes")).expect("decodes")
    }

    /// The strings of each TXT record in the answers.
    fn txt_records(msg: &Message) -> Vec<Vec<Vec<u8>>> {
        msg.answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::TXT(txt) => Some(txt.txt_data.iter().map(|s| s.to_vec()).collect()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn an_instance_without_attributes_sends_a_txt_record_with_one_empty_string() {
        let mut discoverer =
            Discoverer::new("svc".to_owned(), "peer".to_owned()).with_addrs(1, [test_ip()]);
        let one_empty_string = vec![vec![Vec::new()]];

        let response = make_response(&discoverer, &service()).expect("a response");
        assert_eq!(txt_records(&over_the_wire(&response)), one_empty_string);

        // An empty key is no attribute.
        let peer = discoverer.peers.get_mut("peer").expect("own entry");
        peer.txt.insert(String::new(), Some("v".to_owned()));
        let response = make_response(&discoverer, &service()).expect("a response");
        assert_eq!(txt_records(&over_the_wire(&response)), one_empty_string);
    }

    #[test]
    fn a_peer_without_addresses_sends_no_answer_until_it_has_one() {
        let mut discoverer = Discoverer::new("svc".to_owned(), "peer".to_owned());
        let service = service();
        let mut apply = |input| update_response(&mut discoverer, &service, input);
        let types = |msg: Option<Message>| -> Option<Vec<RecordType>> {
            let msg = over_the_wire(&msg?);
            Some(msg.answers.iter().map(Record::record_type).collect())
        };
        let all = Some(vec![RecordType::PTR, RecordType::SRV, RecordType::TXT]);

        let attribute = guardian::Input::SetTxt("k".to_owned(), None);
        assert_eq!(types(apply(attribute)), None);
        let added = apply(guardian::Input::AddAddr(1, vec![test_ip()]));
        assert_eq!(types(added), all);
        assert_eq!(types(apply(guardian::Input::RemoveAddr(test_ip()))), None);
        let added = apply(guardian::Input::AddAddr(1, vec![test_ip()]));
        assert_eq!(types(added), all);
        assert_eq!(types(apply(guardian::Input::RemovePort(1))), None);
    }

    /// What our receiver reads from `packet`.
    async fn read_by_receiver(packet: &[u8]) -> BTreeMap<String, Peer> {
        match received(packet).await {
            MdnsMsg::Response(_, peers) => peers,
            _ => panic!("not a response"),
        }
    }

    /// The message that our receiver gives to the sender for `packet` on IPv4.
    async fn received(packet: &[u8]) -> MdnsMsg {
        use acto::ActoRuntime;
        let runtime = acto::AcTokio::from_handle("receive-test", tokio::runtime::Handle::current());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let sink = runtime.spawn_actor(
            "sink",
            move |mut ctx: ActoCell<MdnsMsg, AcTokioRuntime>| async move {
                while let ActoInput::Message(msg) = ctx.recv().await {
                    let _ = tx.send(msg);
                }
            },
        );
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = socket.local_addr().expect("address");
        let socket = std::sync::Arc::new(socket);
        let (service, target) = (service(), sink.me.clone());
        runtime.spawn_actor("receiver", move |ctx| {
            crate::receiver::receiver(ctx, service, socket, IP::Ipv4, target)
        });
        let from = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        from.send_to(packet, address).await.expect("send");
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("in time")
            .expect("a message")
    }

    fn attributes(peer: &Peer) -> Vec<(&str, Option<&str>)> {
        peer.txt_attributes().collect()
    }

    /// Other implementations set the top bit of the class, the cache-flush bit of RFC 6762
    /// section 10.2. This node does not send it.
    #[tokio::test]
    async fn a_txt_record_with_the_cache_flush_bit_is_read() {
        let discoverer = Discoverer::new("svc".to_owned(), "peer".to_owned())
            .with_addrs(1, [test_ip()])
            .with_txt_attributes([("k".to_owned(), Some("v".to_owned()))])
            .expect("attributes");
        let response = make_response(&discoverer, &service()).expect("a response");
        let mut packet = response.to_vec().expect("encodes");

        // Type TXT, class IN, the TTL.
        let mut head = vec![0, 16, 0, 1];
        head.extend(ANNOUNCE_TTL_SECS.to_be_bytes());
        let found: Vec<usize> = (0..=packet.len() - head.len())
            .filter(|at| packet[*at..].starts_with(&head))
            .collect();
        assert_eq!(found.len(), 1, "1 TXT record");
        packet[found[0] + 2] = 0x80;

        let peers = read_by_receiver(&packet).await;
        assert_eq!(attributes(&peers["peer"]), [("k", Some("v"))]);
    }

    fn hex(msg: &Message) -> String {
        let bytes = msg.to_vec().expect("encodes");
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Older nodes skip each question and record whose class is not IN, so the bytes that
    /// this node sends hold no other class.
    #[test]
    fn the_sent_bytes_hold_the_class_in_only() {
        let discoverer = Discoverer::new("svc".to_owned(), "peer".to_owned())
            .with_addrs(1, [test_ip()])
            .with_txt_attributes([("k".to_owned(), Some("v".to_owned()))])
            .expect("attributes");
        let response = make_response(&discoverer, &service()).expect("a response");
        assert_eq!(
            hex(&make_query(&service())),
            "000000000001000000000000045f737663045f756470056c6f63616c00000c0001"
        );
        assert_eq!(hex(&response), "000084000000000300000001045f737663045f756470056c6f63616c00000c00010000007800070470656572c00cc0270021000100000078001400000000000106706565722d31056c6f63616c00c02700100001000000780004036b3d76c04000010001000000780004c0000201");
    }

    /// RFC 6762 section 5.4: the top bit of the class of a question asks for a unicast
    /// answer. It is a query like any other, and this node answers it by multicast.
    #[tokio::test]
    async fn a_query_with_the_unicast_response_bit_is_a_query() {
        let mut packet = make_query(&service()).to_vec().expect("encodes");
        assert!(matches!(received(&packet).await, MdnsMsg::QueryV4));

        // The class ends the only question.
        let class = packet.len() - 2;
        assert_eq!(packet[class..], [0, 1]);
        packet[class] = 0x80;
        assert!(matches!(received(&packet).await, MdnsMsg::QueryV4));
    }
}
