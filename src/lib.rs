#![doc = include_str!("../README.md")]

mod guardian;
mod receiver;
mod sender;
mod socket;
mod updater;

use acto::{AcTokio, ActoHandle, ActoRef, ActoRuntime, SupervisionRef, TokioJoinHandle};
use hickory_proto::rr::Name;
use socket::{SocketError, Sockets};
use std::{
    collections::BTreeMap,
    fmt::Display,
    net::{IpAddr, Ipv4Addr},
    str::FromStr,
    time::{Duration, Instant},
};
use thiserror::Error;
use tokio::runtime::Handle;

type Callback = Box<dyn FnMut(&str, &Peer) + Send + 'static>;

pub(crate) type TxtData = BTreeMap<String, Option<String>>;

/// Errors that can occur when spawning a swarm discovery service.
#[derive(Debug, Error)]
pub enum SpawnError {
    #[error(transparent)]
    Sockets {
        #[from]
        source: SocketError,
    },
    #[error("Cannot construct service name from name '{name}' and protocol '{protocol}'")]
    ServiceName {
        #[source]
        source: hickory_proto::ProtoError,
        name: String,
        protocol: Protocol,
    },
    #[error("Cannot construct name from peer ID {peer_id}")]
    NameFromPeerId {
        #[source]
        source: hickory_proto::ProtoError,
        peer_id: String,
    },
    #[error("Cannot append service name '{service_name}' to peer ID")]
    AppendServiceName {
        #[source]
        source: hickory_proto::ProtoError,
        service_name: Name,
    },
}

/// Errors that can occur when validating a txt attribute.
#[derive(Debug, Error)]
pub enum TxtAttributeError {
    #[error("Key may not be empty")]
    EmptyKey,
    #[error("Key-value pair is too long, must be shorter than 254 bytes")]
    TooLong,
}

/// Builder for a swarm discovery service.
///
/// # Example
///
/// ```rust
/// use if_addrs::get_if_addrs;
/// use swarm_discovery::Discoverer;
/// use tokio::runtime::Builder;
///
/// // create Tokio runtime
/// let rt = Builder::new_multi_thread()
///     .enable_all()
///     .build()
///     .expect("build runtime");
///
/// // make up some peer ID
/// let peer_id = "peer_id42".to_owned();
///
/// // get local addresses and make up some port
/// let addrs = get_if_addrs().unwrap().into_iter().map(|i| i.addr.ip()).collect::<Vec<_>>();
/// let port = 1234;
///
/// // start announcing and discovering
/// let _guard = Discoverer::new("swarm".to_owned(), peer_id)
///     .with_addrs(port, addrs)
///     .with_callback(|peer_id, peer| {
///         println!("discovered {}: {:?}", peer_id, peer);
///     })
///     .spawn(rt.handle())
///     .expect("discoverer spawn");
/// ```
pub struct Discoverer {
    name: String,
    protocol: Protocol,
    peer_id: String,
    peers: BTreeMap<String, Peer>,
    callback: Callback,
    tau: Duration,
    phi: f32,
    class: IpClass,
    multicast_interfaces: Vec<Ipv4Addr>,
}

/// A peer discovered by the swarm discovery service.
///
/// The discovery yields service instances, which are located by a port and a list of IP addresses.
/// Both IPv4 and IPv6 addresses may be present, depending on the configuration via [Discoverer::with_ip_class].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Peer {
    addrs: Vec<(IpAddr, u16)>,
    last_seen: Instant,
    txt: TxtData,
}

impl Peer {
    /// Creates a new [`Peer`] with no addresses or TXT attributes.
    ///
    /// The last seen timestamp is set to the current time.
    pub(crate) fn new() -> Self {
        Peer {
            addrs: Default::default(),
            last_seen: Instant::now(),
            txt: Default::default(),
        }
    }

    /// Known addresses of this peer, or empty slice in case the peer has expired.
    pub fn addrs(&self) -> &[(IpAddr, u16)] {
        &self.addrs
    }

    /// Returns true if this peer has expired.
    pub fn is_expiry(&self) -> bool {
        self.addrs.is_empty()
    }

    /// Return the age of this peer snapshot.
    ///
    /// Note that observations performed after this Peer structure was handed to
    /// your code are not taken into account; this yields the age of this Peer
    /// snapshot.
    pub fn age(&self) -> Duration {
        self.last_seen.elapsed()
    }

    /// Returns an iterator of the TXT attributes set by the peer.
    ///
    /// See [`Discoverer::with_txt_attributes`] for details on the encoding of
    /// these attributes.
    pub fn txt_attributes(&self) -> impl Iterator<Item = (&str, Option<&str>)> + '_ {
        self.txt
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_ref().map(|v| v.as_str())))
    }

    /// Returns the value for a TXT attribute for this peer.
    ///
    /// Returns `None` if the attribute is missing.
    /// Returns `Some(None)` if the attribute is a boolean, i.e. has no value.
    /// Returns `Some(Some(value))` if the attribute has a value.
    ///
    /// See [`Discoverer::with_txt_attributes`] for details on the encoding of
    /// these attributes.
    pub fn txt_attribute(&self, name: &str) -> Option<Option<&str>> {
        self.txt.get(name).map(|x| x.as_deref())
    }
}

/// This selects which sockets will be created by the [Discoverer].
///
/// Responses will be sent on that socket which received the query.
/// Queries will prefer v4 when available.
/// Default is [IpClass::Auto], which means the socket will figure out what ip classes are available on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum IpClass {
    /// Require the socket to bind to ipv4.
    V4Only,
    /// Require the socket to bind to ipv6.
    V6Only,
    /// Require the socket to bind to both ipv4 and ipv6.
    V4AndV6,
    /// Allow the socket to attempt to bind to both ipv4 and ipv6.
    ///
    /// Only error if the socket is unable to bind to either.
    #[default]
    Auto,
}

impl IpClass {
    /// Returns `true` if IPv4 is enabled.
    pub fn has_v4(self) -> bool {
        matches!(self, Self::V4Only | Self::V4AndV6)
    }

    /// Returns `true` if IPv6 is enabled.
    pub fn has_v6(self) -> bool {
        matches!(self, Self::V6Only | Self::V4AndV6)
    }
}

/// This selects which protocol suffix to use for the service name.
///
/// Default is [Protocol::Udp].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Protocol {
    #[default]
    Udp,
    Tcp,
}

impl Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Protocol::Udp => write!(f, "_udp"),
            Protocol::Tcp => write!(f, "_tcp"),
        }
    }
}

impl Discoverer {
    /// Creates a new builder for a swarm discovery service.
    ///
    /// The `name` is the name of the mDNS service, meaning that it will be discoverable under the name `_name._udp.local.`.
    /// The `peer_id` is the unique identifier of this peer, which will be discoverable under the name `peer_id._name._udp.local.`.
    pub fn new(name: String, peer_id: String) -> Self {
        Self {
            name,
            protocol: Protocol::default(),
            peer_id,
            peers: BTreeMap::new(),
            callback: Box::new(|_, _| {}),
            tau: Duration::from_secs(10),
            phi: 1.0,
            class: IpClass::default(),
            multicast_interfaces: Vec::new(),
        }
    }

    /// Creates a new builder with default cadence and response rate for human interactive applications.
    ///
    /// This sets τ=0.7sec and φ=2.5, see [Discoverer::new] for the `name` and `peer_id` arguments.
    pub fn new_interactive(name: String, peer_id: String) -> Self {
        Self::new(name, peer_id)
            .with_cadence(Duration::from_millis(700))
            .with_response_rate(2.5)
    }

    /// Set the protocol suffix to use for the service name.
    ///
    /// Note that this does not change the protocol used for discovery, which is always UDP-based mDNS.
    /// Default is [Protocol::Udp].
    pub fn with_protocol(mut self, protocol: Protocol) -> Self {
        self.protocol = protocol;
        self
    }

    /// Register the local peer's port and IP addresses, may be called multiple times with additive effect.
    ///
    /// If this method is not called, the local peer will not advertise itself.
    /// It can still discover others.
    pub fn with_addrs(mut self, port: u16, addrs: impl IntoIterator<Item = IpAddr>) -> Self {
        let me = self
            .peers
            .entry(self.peer_id.clone())
            .or_insert_with(Peer::new);
        me.addrs.extend(addrs.into_iter().map(|addr| (addr, port)));
        me.addrs.sort_unstable();
        me.addrs.dedup();
        self
    }

    /// Sets TXT attributes for this peer.
    ///
    /// This crate supports a single TXT record per peer, which contains a list
    /// of key-value pairs of UTF-8 strings. The value is optional: when missing,
    /// the attribute is a flag, simply identified as being present.
    ///
    /// The formatting of the TXT record follows [RFC 6763], with the following
    /// differences to the RFC:
    ///  * Keys and values are interpreted as UTF-8 strings (not only US-ASCII)
    ///  * Keys and values are case-sensitive (not case-insensitive)
    ///
    /// Key and value of each pair may not be longer than 254 bytes combined.
    /// Returns an error if the length is exceeded.
    ///
    /// The total length of all attributes is not checked here. You should make sure
    /// to keep the total length of all attributes at a few hundred bytes so that
    /// the resulting DNS packet does not exceed the UDP MTU.
    ///
    /// [RFC 6763]: https://datatracker.ietf.org/doc/html/rfc6763#section-6
    pub fn with_txt_attributes(
        mut self,
        attributes: impl IntoIterator<Item = (String, Option<String>)>,
    ) -> Result<Self, TxtAttributeError> {
        let me = self
            .peers
            .entry(self.peer_id.clone())
            .or_insert_with(Peer::new);
        for (key, value) in attributes.into_iter() {
            validate_txt_attribute(&key, value.as_deref())?;
            me.txt.insert(key, value);
        }
        Ok(self)
    }

    /// Register a callback to be called when a peer is discovered or its addresses change.
    ///
    /// When a peer is removed, the callback will be called with an empty list of addresses.
    /// This happens after not receiving any responses for a time period greater than three
    /// times the estimated swarm size divided by the response frequency.
    pub fn with_callback(mut self, callback: impl FnMut(&str, &Peer) + Send + 'static) -> Self {
        self.callback = Box::new(callback);
        self
    }

    /// Set the discovery time target.
    ///
    /// After roughly this time a new peer should have discovered some parts of the swarm.
    /// The worst-case latency is 1.2•τ.
    ///
    /// Note that the product τ•φ must be greater than 1 for the rate limiting to work correctly.
    /// For human interactive applications it is recommended to set τ=0.7s and φ=2.5 (see [Discoverer::new_interactive]).
    ///
    /// Below 200 ms (and at 200 ms when `cutoff >= 10` and `swarm_size == cutoff`), the silence
    /// limit reaches zero so each node answers in each round, and when
    /// `tau < 200 * r / (2 * r - 1) ms` (where `r = swarm_size / cutoff`) a worst-case round
    /// exceeds the peer grace period so a healthy peer can be dropped.
    ///
    /// The default is 10 seconds.
    pub fn with_cadence(mut self, tau: Duration) -> Self {
        self.tau = tau;
        self
    }

    /// Set the response frequency target in Hz.
    ///
    /// While query-response cycles follow the configured cadence (see [Discoverer::with_cadence]),
    /// the response rate determines the (soft) maximum of how many responses should be received per second.
    ///
    /// With cadence 10sec, setting this to 1.0Hz means that at most 10 responses will be received per cycle.
    /// Setting it to 0.5Hz means that up to roughly 5 responses will be received per cycle.
    ///
    /// Note that the product τ•φ must be greater than 1 for the rate limiting to work correctly.
    /// For human interactive applications it is recommended to set τ=0.7s and φ=2.5 (see [Discoverer::new_interactive]).
    ///
    /// The default is 1.0Hz.
    pub fn with_response_rate(mut self, phi: f32) -> Self {
        self.phi = phi;
        self
    }

    /// Set which IP classes to use.
    ///
    /// The default is to use both IPv4 and IPv6, where IPv4 is preferred for sending queries.
    /// Responses will be sent using that class which the query used.
    pub fn with_ip_class(mut self, class: IpClass) -> Self {
        self.class = class;
        self
    }

    /// Set which IPv4 addresses to use for sending multicast messages.
    ///
    /// By default (empty vector), multicast messages are sent only on the default interface.
    /// Provide a list of local IPv4 addresses to send multicast messages on specific interfaces.
    ///
    /// This improves discovery in multi-homed environments where peers may be on different
    /// network segments. Note that this only affects IPv4; IPv6 multicast always uses the
    /// default interface.
    pub fn with_multicast_interfaces_v4(mut self, interfaces: Vec<Ipv4Addr>) -> Self {
        self.multicast_interfaces = interfaces;
        self
    }

    /// Start the discovery service.
    ///
    /// This will spawn asynchronous tasks and return a guard which will stop the discovery when dropped.
    /// Changing the configuration is done by stopping the discovery and starting a new one.
    pub fn spawn(self, handle: &Handle) -> Result<DropGuard, SpawnError> {
        let _entered = handle.enter();
        let sockets = Sockets::new(self.class, self.multicast_interfaces.clone())?;
        tracing::trace!(?sockets, "created new sockets");

        let service_name = Name::from_str(&format!("_{}.{}.local.", self.name, self.protocol))
            .map_err(|source| SpawnError::ServiceName {
                source,
                name: self.name.clone(),
                protocol: self.protocol,
            })?;
        // need to test this here so it won't fail in the actor
        Name::from_str(&self.peer_id)
            .map_err(|source| SpawnError::NameFromPeerId {
                source,
                peer_id: self.peer_id.clone(),
            })?
            .append_domain(&service_name)
            .map_err(|source| SpawnError::AppendServiceName {
                source,
                service_name: service_name.clone(),
            })?;

        Ok(self.start(handle, sockets, service_name))
    }

    fn start(self, handle: &Handle, sockets: Sockets, service_name: Name) -> DropGuard {
        let rt = AcTokio::from_handle("swarm-discovery", handle.clone());
        let SupervisionRef { me, handle } = rt.spawn_actor("guardian", move |ctx| {
            guardian::guardian(ctx, self, sockets, service_name)
        });

        DropGuard {
            task: Some(handle),
            aref: me,
            _rt: rt,
        }
    }
}

/// A guard which will keep the discovery running until it is dropped.
///
/// You can also use this guard to modify the local addresses while the discovery is running.
#[must_use = "dropping this value will stop the mDNS discovery"]
pub struct DropGuard {
    task: Option<TokioJoinHandle<()>>,
    aref: ActoRef<guardian::Input>,
    _rt: AcTokio,
}

impl DropGuard {
    /// Remove all local addresses and stop advertising.
    pub fn remove_all(&self) {
        self.aref.send(guardian::Input::RemoveAll);
    }

    /// Remove a specific port from the local addresses.
    pub fn remove_port(&self, port: u16) {
        self.aref.send(guardian::Input::RemovePort(port));
    }

    /// Remove a specific address from the local addresses.
    pub fn remove_addr(&self, addr: IpAddr) {
        self.aref.send(guardian::Input::RemoveAddr(addr));
    }

    /// Add a port and addresses to the local addresses.
    pub fn add(&self, port: u16, addrs: Vec<IpAddr>) {
        self.aref.send(guardian::Input::AddAddr(port, addrs));
    }

    /// Sets a TXT attribute for this peer.
    ///
    /// See [`Discoverer::with_txt_attributes`] for details on the encoding of
    /// these attributes.
    ///
    /// Key and value together may not be longer than 254 bytes. Returns an
    /// error if the length is exceeded.
    ///
    /// The total length of all attributes is not checked here. You should make sure
    /// to keep the total length of all attributes at a few hundred bytes so that
    /// the resulting DNS packet does not exceed the UDP MTU.
    pub fn set_txt_attribute(
        &self,
        key: String,
        value: Option<String>,
    ) -> Result<(), TxtAttributeError> {
        validate_txt_attribute(&key, value.as_deref())?;
        self.aref.send(guardian::Input::SetTxt(key, value));
        Ok(())
    }

    /// Removes a TXT attribute.
    pub fn remove_txt_attribute(&self, key: String) {
        self.aref.send(guardian::Input::RemoveTxt(key));
    }

    /// Add a new IPv4 interface for multicast operations.
    ///
    /// This allows adding network interfaces dynamically after the discovery service
    /// has started. Useful for systems where network interfaces may come up after
    /// the application starts.
    ///
    /// Note: This only affects IPv4. IPv6 multicast always uses the default interface.
    pub fn add_interface_v4(&self, interface: Ipv4Addr) {
        self.aref
            .send(guardian::Input::AddInterface(IpAddr::V4(interface)));
    }

    /// Remove an IPv4 interface from multicast operations.
    ///
    /// This stops sending multicast messages on the specified interface.
    ///
    /// Note: This only affects IPv4. IPv6 multicast always uses the default interface.
    pub fn remove_interface_v4(&self, interface: Ipv4Addr) {
        self.aref
            .send(guardian::Input::RemoveInterface(IpAddr::V4(interface)));
    }
}

impl Drop for DropGuard {
    fn drop(&mut self) {
        self.task.take().unwrap().abort();
    }
}

fn validate_txt_attribute(key: &str, value: Option<&str>) -> Result<(), TxtAttributeError> {
    if key.is_empty() {
        Err(TxtAttributeError::EmptyKey)
    } else if key.len() + value.as_ref().map(|v| v.len()).unwrap_or_default() > 254 {
        Err(TxtAttributeError::TooLong)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::sync::mpsc;

    #[cfg(target_os = "linux")]
    fn disable_multicast_all_v4(socket: &tokio::net::UdpSocket) {
        socket2::SockRef::from(socket)
            .set_multicast_all_v4(false)
            .expect("disable IP_MULTICAST_ALL");
    }

    #[cfg(not(target_os = "linux"))]
    fn disable_multicast_all_v4(_socket: &tokio::net::UdpSocket) {}

    #[cfg(target_os = "linux")]
    fn disable_multicast_all_v6(socket: &tokio::net::UdpSocket) {
        socket2::SockRef::from(socket)
            .set_multicast_all_v6(false)
            .expect("disable IPV6_MULTICAST_ALL");
    }

    #[cfg(not(target_os = "linux"))]
    fn disable_multicast_all_v6(_socket: &tokio::net::UdpSocket) {}

    /// An unsolicited announcement has no query family, so a node with both sockets open must
    /// announce on IPv6 as well as IPv4.
    #[tokio::test]
    async fn an_announcement_reaches_ipv6_when_both_families_are_open() {
        let (Some(reader_v6), Some(writer_v6)) =
            (socket::socket_v6_for_test(), socket::socket_v6_for_test())
        else {
            eprintln!("skipping test: no IPv6 multicast interface available");
            return;
        };
        let handle = Handle::current();
        let service = format!("annv6{}", std::process::id());
        let service_name =
            Name::from_str(&format!("_{service}._udp.local.")).expect("a service name");
        let (tx, mut rx) = mpsc::unbounded_channel();

        let reader_sockets = Sockets::from_parts_for_test(None, Some(reader_v6), Vec::new());
        let _reader = Discoverer::new(service.clone(), "reader".to_owned())
            .with_cadence(Duration::from_secs(60))
            .with_callback(move |peer, record| {
                if peer == "writer" && !record.addrs().is_empty() {
                    tx.send(()).ok();
                }
            })
            .start(&handle, reader_sockets, service_name.clone());

        let writer_sockets = Sockets::from_parts_for_test(
            Some(socket::socket_v4(None).expect("v4 socket")),
            Some(writer_v6),
            Vec::new(),
        );
        let _writer = Discoverer::new(service, "writer".to_owned())
            .with_cadence(Duration::from_secs(60))
            .with_addrs(1, [IpAddr::from([192, 0, 2, 2])])
            .start(&handle, writer_sockets, service_name);

        let heard = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;
        assert!(
            matches!(heard, Ok(Some(()))),
            "IPv6 reader did not hear announcement from dual-stack writer within 2 s"
        );
    }
    /// A record that keeps changing faster than the announce delay must still be announced.
    #[tokio::test]
    async fn a_record_that_changes_rapidly_is_still_announced() {
        let handle = Handle::current();
        let service = format!("churn{}", std::process::id());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let loopback = vec![Ipv4Addr::LOCALHOST];

        // Long cadence so neither node sends a query during the test; every packet is an announcement.
        let _reader = Discoverer::new(service.clone(), "reader".to_owned())
            .with_ip_class(IpClass::V4Only)
            .with_multicast_interfaces_v4(loopback.clone())
            .with_cadence(Duration::from_secs(60))
            .with_callback(move |peer, record| {
                if peer == "writer" && !record.addrs().is_empty() {
                    tx.send(()).ok();
                }
            })
            .spawn(&handle)
            .expect("reader starts");

        let writer = Discoverer::new(service, "writer".to_owned())
            .with_ip_class(IpClass::V4Only)
            .with_multicast_interfaces_v4(loopback)
            .with_cadence(Duration::from_secs(60))
            .spawn(&handle)
            .expect("writer starts");

        // Let the initial empty announcement fire while the writer has no address yet.
        tokio::time::sleep(Duration::from_millis(50)).await;

        writer.add(1, vec![IpAddr::from([192, 0, 2, 2])]);
        let mut heard = false;
        for i in 0..100u32 {
            writer
                .set_txt_attribute("seq".to_owned(), Some(i.to_string()))
                .expect("valid txt");
            if rx.try_recv().is_ok() {
                heard = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            heard,
            "a record updated every 5 ms was not announced within 500 ms"
        );
    }

    /// Traffic on IPv6 must not hide that IPv4 lost its multicast group membership.
    #[tokio::test]
    async fn a_node_that_lost_ipv4_hears_again_despite_ipv6_traffic() {
        let (Some(reader_v6), Some(peer_v6)) =
            (socket::socket_v6_for_test(), socket::socket_v6_for_test())
        else {
            eprintln!("skipping test: no IPv6 multicast interface available");
            return;
        };
        let handle = Handle::current();
        let service = format!("v4deaf{}", std::process::id());
        let service_name =
            Name::from_str(&format!("_{service}._udp.local.")).expect("a service name");
        let (sender, mut heard) = mpsc::unbounded_channel();
        let sockets = Sockets::from_parts_for_test(
            Some(socket::socket_v4(None).expect("v4 socket")),
            Some(reader_v6),
            Vec::new(),
        );
        let _reader = Discoverer::new_interactive(service.clone(), "reader".to_owned())
            .with_callback(move |peer, record| {
                if !record.addrs().is_empty() {
                    sender.send(peer.to_owned()).ok();
                }
            })
            .start(&handle, sockets.clone(), service_name.clone());
        let socket_v4 = sockets.v4().expect("an IPv4 socket");
        disable_multicast_all_v4(&socket_v4);
        socket_v4
            .leave_multicast_v4(socket::MDNS_IPV4, Ipv4Addr::UNSPECIFIED)
            .expect("reader leaves IPv4 group");

        let v6_sockets = Sockets::from_parts_for_test(None, Some(peer_v6), Vec::new());
        let _v6_peer = Discoverer::new_interactive(service.clone(), "v6peer".to_owned())
            .with_cadence(Duration::from_millis(500))
            .with_addrs(1, [IpAddr::from(Ipv6Addr::LOCALHOST)])
            .start(&handle, v6_sockets, service_name);

        let _v4_writer = Discoverer::new_interactive(service, "v4writer".to_owned())
            .with_ip_class(IpClass::V4Only)
            .with_addrs(1, [IpAddr::from([192, 0, 2, 2])])
            .spawn(&handle)
            .expect("v4 writer starts");

        let mut saw_v6 = false;
        let mut saw_v4 = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
        while !(saw_v6 && saw_v4) {
            let Ok(Some(peer)) = tokio::time::timeout_at(deadline, heard.recv()).await else {
                break;
            };
            if peer == "v6peer" {
                saw_v6 = true;
            } else if peer == "v4writer" {
                saw_v4 = true;
            }
        }
        assert!(saw_v6, "reader did not hear IPv6 traffic in the test");
        assert!(
            saw_v4,
            "reader with lost IPv4 group did not hear IPv4 writer while IPv6 traffic arrived"
        );
    }

    /// Traffic on IPv6 must not hide that a named IPv4 interface lost its multicast group
    /// membership.
    #[tokio::test]
    async fn a_node_that_lost_named_ipv4_interface_hears_again_despite_ipv6_traffic() {
        let (Some(reader_v6), Some(peer_v6)) =
            (socket::socket_v6_for_test(), socket::socket_v6_for_test())
        else {
            eprintln!("skipping test: no IPv6 multicast interface available");
            return;
        };
        let handle = Handle::current();
        let service = format!("v4ifdeaf{}", std::process::id());
        let service_name =
            Name::from_str(&format!("_{service}._udp.local.")).expect("a service name");
        let loopback = vec![Ipv4Addr::LOCALHOST];
        let (sender, mut heard) = mpsc::unbounded_channel();
        let sockets = Sockets::from_parts_for_test(
            Some(socket::socket_v4(None).expect("v4 socket")),
            Some(reader_v6),
            loopback.clone(),
        );
        let _reader = Discoverer::new_interactive(service.clone(), "reader".to_owned())
            .with_callback(move |peer, record| {
                if !record.addrs().is_empty() {
                    sender.send(peer.to_owned()).ok();
                }
            })
            .start(&handle, sockets.clone(), service_name.clone());
        let socket_v4 = sockets.v4().expect("an IPv4 socket");
        disable_multicast_all_v4(&socket_v4);
        socket_v4
            .leave_multicast_v4(socket::MDNS_IPV4, Ipv4Addr::LOCALHOST)
            .expect("reader leaves named IPv4 interface group");
        let _ = socket_v4.leave_multicast_v4(socket::MDNS_IPV4, Ipv4Addr::UNSPECIFIED);

        let v6_sockets = Sockets::from_parts_for_test(None, Some(peer_v6), Vec::new());
        let _v6_peer = Discoverer::new_interactive(service.clone(), "v6peer".to_owned())
            .with_cadence(Duration::from_millis(200))
            .with_addrs(1, [IpAddr::from(Ipv6Addr::LOCALHOST)])
            .start(&handle, v6_sockets, service_name);

        let _v4_writer = Discoverer::new_interactive(service, "v4writer".to_owned())
            .with_ip_class(IpClass::V4Only)
            .with_multicast_interfaces_v4(loopback)
            .with_addrs(1, [IpAddr::from([192, 0, 2, 2])])
            .spawn(&handle)
            .expect("v4 writer starts");

        let mut saw_v6 = false;
        let mut saw_v4 = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
        while !(saw_v6 && saw_v4) {
            let Ok(Some(peer)) = tokio::time::timeout_at(deadline, heard.recv()).await else {
                break;
            };
            if peer == "v6peer" {
                saw_v6 = true;
            } else if peer == "v4writer" {
                saw_v4 = true;
            }
        }
        assert!(saw_v6, "reader did not hear IPv6 traffic in the test");
        assert!(
            sockets.refresh_count(socket::IP::Ipv4) >= 1,
            "expected IPv4 multicast refresh before recovery"
        );
        assert!(
            saw_v4,
            "reader with lost named IPv4 interface group did not hear IPv4 writer while IPv6 traffic arrived"
        );
    }

    /// Traffic on IPv4 must not hide that IPv6 lost its multicast group membership when default
    /// multicast interfaces are used.
    #[tokio::test]
    async fn a_node_that_lost_ipv6_hears_again_despite_ipv4_traffic() {
        let (Some((reader_v6, reader_v6_iface)), Some(writer_v6)) =
            (socket::socket_v6_for_test(), socket::socket_v6_for_test())
        else {
            eprintln!("skipping test: no IPv6 multicast interface available");
            return;
        };
        let handle = Handle::current();
        let service = format!("v6deaf{}", std::process::id());
        let service_name =
            Name::from_str(&format!("_{service}._udp.local.")).expect("a service name");
        let (sender, mut heard) = mpsc::unbounded_channel();
        let sockets = Sockets::from_parts_for_test(
            Some(socket::socket_v4(None).expect("v4 socket")),
            Some((reader_v6, reader_v6_iface)),
            Vec::new(),
        );
        let _reader = Discoverer::new_interactive(service.clone(), "reader".to_owned())
            .with_callback(move |peer, record| {
                if !record.addrs().is_empty() {
                    sender.send(peer.to_owned()).ok();
                }
            })
            .start(&handle, sockets.clone(), service_name.clone());
        let socket_v6 = sockets.v6().expect("an IPv6 socket");
        disable_multicast_all_v6(&socket_v6);
        socket_v6
            .leave_multicast_v6(&socket::MDNS_IPV6, reader_v6_iface)
            .expect("reader leaves IPv6 group");

        let _v4_peer = Discoverer::new_interactive(service.clone(), "v4peer".to_owned())
            .with_ip_class(IpClass::V4Only)
            .with_cadence(Duration::from_millis(500))
            .with_addrs(1, [IpAddr::from([192, 0, 2, 1])])
            .spawn(&handle)
            .expect("v4 peer starts");

        let v6_sockets = Sockets::from_parts_for_test(None, Some(writer_v6), Vec::new());
        let _v6_writer = Discoverer::new_interactive(service, "v6writer".to_owned())
            .with_addrs(1, [IpAddr::from(Ipv6Addr::LOCALHOST)])
            .start(&handle, v6_sockets, service_name);

        let mut saw_v4 = false;
        let mut saw_v6 = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
        while !(saw_v4 && saw_v6) {
            let Ok(Some(peer)) = tokio::time::timeout_at(deadline, heard.recv()).await else {
                break;
            };
            if peer == "v4peer" {
                saw_v4 = true;
            } else if peer == "v6writer" {
                saw_v6 = true;
            }
        }
        assert!(saw_v4, "reader did not hear IPv4 traffic in the test");
        assert!(
            saw_v6,
            "reader with lost IPv6 group did not hear IPv6 writer while IPv4 traffic arrived"
        );
    }

    /// A node whose IPv6 socket sends probes that do not loop back refreshes IPv6 after
    /// `DEAF_PROBES` unheard probes; that refresh must not keep restarting unsolicited announcements.
    #[tokio::test]
    async fn a_refresh_on_a_silent_family_does_not_restart_announcements() {
        use hickory_proto::{
            op::{Message, MessageType, OpCode},
            rr::{rdata, RData, Record},
        };

        // Bind IPv6 to an ephemeral port (!= 5353) so outgoing queries succeed on ff02::fb:5353
        // while the socket never receives them back on any OS or virtual bridge.
        let Some(v6) = socket::socket_v6_for_test_on_port(0) else {
            eprintln!("skipping test: no IPv6 multicast interface available");
            return;
        };
        let handle = Handle::current();
        let service = format!("silentfam{}", std::process::id());
        let service_name =
            Name::from_str(&format!("_{service}._udp.local.")).expect("a service name");
        let loopback = vec![Ipv4Addr::LOCALHOST];
        let (tx, mut rx) = mpsc::unbounded_channel();

        let _reader = Discoverer::new(service.clone(), "reader".to_owned())
            .with_ip_class(IpClass::V4Only)
            .with_multicast_interfaces_v4(loopback.clone())
            .with_cadence(Duration::from_secs(60))
            .with_callback(move |peer, record| {
                if peer == "writer" && !record.addrs().is_empty() {
                    tx.send(()).ok();
                }
            })
            .spawn(&handle)
            .expect("reader starts");

        // Suppress query responses on IPv4 with response-only packets (no queries) so the writer
        // sends its own queries on both IPv4 and IPv6 while staying silent within its silence limit.
        let mut packets = Vec::new();
        for chunk in (0..30usize).collect::<Vec<_>>().chunks(10) {
            let mut msg = Message::new(0, MessageType::Response, OpCode::Query);
            for id in chunk {
                let name = Name::from_str(&format!("crowd{id}"))
                    .and_then(|n| n.append_domain(&service_name))
                    .expect("crowd name");
                let target = Name::from_str(&format!("crowd{id}-1.local.")).expect("target");
                msg.add_answer(Record::from_rdata(
                    name,
                    0,
                    RData::SRV(rdata::SRV::new(0, 0, 1, target.clone())),
                ));
                msg.add_additional(Record::from_rdata(
                    target,
                    0,
                    RData::A(rdata::A(Ipv4Addr::new(192, 0, 2, 1))),
                ));
            }
            packets.push(msg.to_vec().expect("encode crowd"));
        }
        let suppressor_sock = socket::socket_v4(Some(Ipv4Addr::LOCALHOST)).expect("loopback sock");
        let suppressor = tokio::spawn(async move {
            loop {
                for pkt in &packets {
                    let _ = suppressor_sock
                        .send_to(pkt, (socket::MDNS_IPV4, socket::MDNS_PORT))
                        .await;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        });

        let writer_sockets = Sockets::from_parts_for_test(
            Some(socket::socket_v4(None).expect("v4 socket")),
            Some(v6),
            loopback,
        );
        let _writer = Discoverer::new_interactive(service, "writer".to_owned())
            .with_cadence(Duration::from_millis(150))
            .with_addrs(1, [IpAddr::from([192, 0, 2, 2])])
            .start(&handle, writer_sockets.clone(), service_name);

        // Wait for the two initial announcements (at 20 ms and ~1.02 s) to finish.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        while rx.try_recv().is_ok() {}

        let refreshes_before = writer_sockets.refresh_count(socket::IP::Ipv6);

        // For 4 s (well under the 8.9 s silence limit for 30 peers), IPv6 refreshes at least once.
        let mut extra_announcements = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        while let Ok(Some(())) = tokio::time::timeout_at(deadline, rx.recv()).await {
            extra_announcements += 1;
        }
        suppressor.abort();

        let refreshes_during = writer_sockets.refresh_count(socket::IP::Ipv6) - refreshes_before;
        assert!(
            refreshes_during >= 1,
            "expected at least one IPv6 multicast refresh during the 4 s observation window"
        );
        assert_eq!(
            extra_announcements, 0,
            "refreshing a silent family {refreshes_during} times triggered {extra_announcements} extra announcements"
        );
    }

    /// A writer that lost its multicast membership is still heard by a later reader and recovers
    /// membership without needing refresh to restart unsolicited announcements.
    #[tokio::test]
    async fn a_writer_that_lost_multicast_is_still_heard_and_recovers() {
        let handle = Handle::current();
        let service = format!("deafwr{}", std::process::id());
        let service_name =
            Name::from_str(&format!("_{service}._udp.local.")).expect("a service name");
        let (writer_tx, mut writer_heard) = mpsc::unbounded_channel();
        let writer_sockets = Sockets::new(IpClass::V4Only, Vec::new()).expect("v4 socket");
        let _writer = Discoverer::new_interactive(service.clone(), "writer".to_owned())
            .with_addrs(1, [IpAddr::from([192, 0, 2, 2])])
            .with_callback(move |peer, record| {
                if !record.addrs().is_empty() {
                    writer_tx.send(peer.to_owned()).ok();
                }
            })
            .start(&handle, writer_sockets.clone(), service_name);
        let writer_v4 = writer_sockets.v4().expect("writer v4 socket");
        disable_multicast_all_v4(&writer_v4);
        writer_v4
            .leave_multicast_v4(socket::MDNS_IPV4, Ipv4Addr::UNSPECIFIED)
            .expect("writer leaves IPv4 group");

        // Let the writer's initial two announcements pass before the reader joins.
        tokio::time::sleep(Duration::from_millis(1500)).await;

        let (reader_tx, mut reader_heard) = mpsc::unbounded_channel();
        let _reader = Discoverer::new_interactive(service, "reader".to_owned())
            .with_ip_class(IpClass::V4Only)
            .with_addrs(1, [IpAddr::from([192, 0, 2, 3])])
            .with_callback(move |peer, record| {
                if !record.addrs().is_empty() {
                    reader_tx.send(peer.to_owned()).ok();
                }
            })
            .spawn(&handle)
            .expect("reader starts");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut reader_saw_writer = false;
        let mut writer_saw_reader = false;
        while !(reader_saw_writer && writer_saw_reader) {
            tokio::select! {
                res = tokio::time::timeout_at(deadline, reader_heard.recv()), if !reader_saw_writer => {
                    match res {
                        Ok(Some(peer)) if peer == "writer" => reader_saw_writer = true,
                        Ok(Some(_)) => {}
                        _ => break,
                    }
                }
                res = tokio::time::timeout_at(deadline, writer_heard.recv()), if !writer_saw_reader => {
                    match res {
                        Ok(Some(peer)) if peer == "reader" => writer_saw_reader = true,
                        Ok(Some(_)) => {}
                        _ => break,
                    }
                }
            }
        }
        assert!(reader_saw_writer, "reader did not hear the deaf writer");
        assert!(
            writer_saw_reader,
            "deaf writer did not recover its group and hear the reader"
        );
    }

    /// A change of the network can end the membership of a socket in the multicast group, and the socket gives no
    /// error. The node hears nothing from then on, not even its own queries.
    #[tokio::test]
    async fn a_node_that_lost_the_multicast_group_hears_again() {
        let handle = Handle::current();
        let service = format!("lost{}", std::process::id());
        let service_name =
            Name::from_str(&format!("_{service}._udp.local.")).expect("a service name");
        let (sender, mut heard) = mpsc::unbounded_channel();
        let sockets = Sockets::new(IpClass::V4Only, Vec::new()).expect("the sockets");
        let _reader = Discoverer::new_interactive(service.clone(), "reader".to_owned())
            .with_callback(move |peer, _| {
                sender.send(peer.to_owned()).ok();
            })
            .start(&handle, sockets.clone(), service_name);
        let socket = sockets.v4().expect("an IPv4 socket");
        disable_multicast_all_v4(&socket);
        socket
            .leave_multicast_v4(socket::MDNS_IPV4, Ipv4Addr::UNSPECIFIED)
            .expect("the reader leaves the group");

        let _writer = Discoverer::new_interactive(service, "writer".to_owned())
            .with_ip_class(IpClass::V4Only)
            .with_addrs(1, [IpAddr::from([192, 0, 2, 2])])
            .spawn(&handle)
            .expect("the writer starts");

        let first = tokio::time::timeout(Duration::from_secs(10), heard.recv()).await;
        assert_eq!(
            first.ok().flatten().as_deref(),
            Some("writer"),
            "a node that lost the group did not hear the writer within 10 s"
        );
    }

    #[tokio::test]
    async fn test_change_addresses() {
        let handle = tokio::runtime::Handle::current();

        let peer_id1 = "test_peer1".to_string();
        let peer_id2 = "test_peer2".to_string();

        let (tx, mut rx) = mpsc::channel(10);

        // First Discoverer (the one we're testing)
        let discoverer1 = Discoverer::new("test_service".to_string(), peer_id1.clone())
            .with_addrs(8000, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))])
            .with_multicast_interfaces_v4(vec![Ipv4Addr::new(127, 0, 0, 1)])
            .with_cadence(Duration::from_secs(1))
            .with_response_rate(1.0);

        let guard1 = discoverer1
            .spawn(&handle)
            .expect("Failed to spawn discoverer1");

        // Second Discoverer (to verify the changes). It uses the same
        // multicast interface as the first one: multicast sent on the
        // loopback interface is only delivered to members on the loopback
        // interface, which also keeps this test independent of the host's
        // default route.
        let discoverer2 = Discoverer::new("test_service".to_string(), peer_id2)
            .with_multicast_interfaces_v4(vec![Ipv4Addr::new(127, 0, 0, 1)])
            .with_callback(move |id, peer| {
                if id == peer_id1 {
                    tx.try_send(peer.clone()).ok();
                }
            });

        let _guard2 = discoverer2
            .spawn(&handle)
            .expect("Failed to spawn discoverer2");

        // Wait for initial discovery with a timeout
        let initial_peer = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("Timeout waiting for initial peer")
            .expect("Failed to receive initial peer");
        assert_eq!(initial_peer.addrs().len(), 1);
        assert_eq!(
            initial_peer.addrs()[0],
            (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8000)
        );

        // Change addresses
        guard1.add(
            9000,
            vec![IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1))],
        );
        guard1.remove_port(8000);

        // Wait for the update to be discovered
        let updated_peer = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(peer) = rx.recv().await {
                    if peer.addrs().len() == 1 && peer.addrs()[0].1 == 9000 {
                        return Ok(peer);
                    }
                } else {
                    return Err("Failed to receive updated peer");
                }
            }
        })
        .await
        .expect("Timeout waiting for updated peer")
        .expect("Failed to receive updated peer");

        assert_eq!(updated_peer.addrs().len(), 1);
        assert_eq!(
            updated_peer.addrs()[0],
            (IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)), 9000)
        );

        // Stop the discoverers
        drop(guard1);
    }
}
