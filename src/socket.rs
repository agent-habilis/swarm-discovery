use crate::IpClass;
use hickory_proto::op::Message;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, RwLock,
    },
};
use thiserror::Error;
use tokio::net::UdpSocket;

pub const MDNS_PORT: u16 = 5353;
pub const MDNS_IPV4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_IPV6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum IP {
    Ipv4,
    Ipv6,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sent {
    pub v4: bool,
    pub v6: bool,
}

impl std::fmt::Display for IP {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IP::Ipv4 => write!(f, "IPv4"),
            IP::Ipv6 => write!(f, "IPv6"),
        }
    }
}

/// Errors that can occur when creating and configuring an IPv4 or IPv6 socket.
#[derive(Debug, Error)]
pub enum SocketError {
    #[error("{domain}: error creating new socket for")]
    NewSocket {
        domain: IP,
        #[source]
        source: std::io::Error,
    },
    #[error("{domain}: error setting the reuse address")]
    ReuseAddress {
        domain: IP,
        #[source]
        source: std::io::Error,
    },
    #[cfg(unix)]
    #[error("{domain}: error setting the reuse port")]
    ReusePort {
        domain: IP,
        #[source]
        source: std::io::Error,
    },
    #[error("{domain}: error binding the socket for")]
    Bind {
        domain: IP,
        #[source]
        source: std::io::Error,
    },
    #[error("{domain}: error setting multicast loop")]
    SetMulticastLoop {
        domain: IP,
        #[source]
        source: std::io::Error,
    },
    #[error("{domain}: error joining multicast")]
    JoinMulticast {
        domain: IP,
        #[source]
        source: std::io::Error,
    },
    #[error("{domain}: error setting the multicast ttl")]
    MulticastTtl {
        domain: IP,
        #[source]
        source: std::io::Error,
    },
    #[error("{domain}: error setting the multicast interface")]
    SetMulticastIf {
        domain: IP,
        #[source]
        source: std::io::Error,
    },
    #[error("{domain}: error setting the socket to non-blocking mode")]
    SetNonBlocking {
        domain: IP,
        #[source]
        source: std::io::Error,
    },
    #[error("{domain}: error creating a UDP socket from a standard socket")]
    UdpSocket {
        domain: IP,
        #[source]
        source: std::io::Error,
    },
    #[error("Cannot bind to IPv4 or IPv6")]
    CannotBind,
}

pub fn socket_v4(interface_addr: Option<Ipv4Addr>) -> Result<UdpSocket, SocketError> {
    let group_on = interface_addr.unwrap_or(Ipv4Addr::UNSPECIFIED);
    socket_v4_in_group(interface_addr, group_on)
}

/// Opens [`socket_v4`] and joins the multicast group on the interface `group_on`.
fn socket_v4_in_group(
    interface_addr: Option<Ipv4Addr>,
    group_on: Ipv4Addr,
) -> Result<UdpSocket, SocketError> {
    // Make sure we bind to a specific interface if specified
    let bind_addr = match interface_addr {
        Some(addr) => SocketAddrV4::new(addr, MDNS_PORT).into(),
        None => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT).into(),
    };

    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|source| {
        SocketError::NewSocket {
            domain: IP::Ipv4,
            source,
        }
    })?;
    socket
        .set_reuse_address(true)
        .map_err(|source| SocketError::ReuseAddress {
            domain: IP::Ipv4,
            source,
        })?;
    // Best-effort: some platforms (e.g. esp-idf/lwIP) declare SO_REUSEPORT but
    // leave it unimplemented (setsockopt returns ENOPROTOOPT). It is not needed
    // for a single process binding the mDNS port, and a genuine "port in use"
    // still surfaces at bind(), so tolerate a failure here instead of aborting.
    //
    // illumos/Solaris/Cygwin are excluded entirely (not just handled via the
    // fallback above) because `socket2` does not compile `set_reuse_port` for
    // them at all -- there's no `SO_REUSEPORT` in `libc` for those targets,
    // because the OS itself has no such socket option (confirmed: illumos has
    // never integrated SO_REUSEPORT support, see e.g. the OmniOS/SmartOS
    // bug trackers). Same reasoning `socket2`'s own `set_reuse_port` cfg gate
    // uses.
    #[cfg(all(
        unix,
        not(any(
            target_os = "illumos",
            target_os = "solaris",
            target_os = "cygwin"
        ))
    ))]
    if let Err(e) = socket.set_reuse_port(true) {
        tracing::debug!("set_reuse_port (IPv4) failed, continuing: {e}");
    }
    socket
        .bind(&bind_addr)
        .map_err(|source| SocketError::Bind {
            domain: IP::Ipv4,
            source,
        })?;
    socket
        .set_multicast_loop_v4(true)
        .map_err(|source| SocketError::SetMulticastLoop {
            domain: IP::Ipv4,
            source,
        })?;

    // Join the multicast group once, on the interface of the default route.
    //
    // Group membership is per interface, so packets arriving on any other
    // interface are not delivered to this socket. IP_MULTICAST_ALL would
    // paper over this on Linux when another membership exists, but that
    // socket option is Linux-only; on macOS and other BSD-derived systems
    // reception from non-default interfaces does not work. The per-interface
    // sockets cannot take over reception either: they are bound to a unicast
    // address and therefore never match multicast-destined packets. Reception
    // on further interfaces is instead set up by
    // `Sockets::join_group_on_main_v4`, which joins the group per interface on
    // this main wildcard socket.
    //
    // A host without a default or multicast route (e.g. an offline access
    // point) has no interface to resolve INADDR_ANY to, and the kernel fails
    // this join with ENODEV. The per-interface joins still cover reception
    // there, so only an interface-specific join is fatal.
    match socket.join_multicast_v4(&MDNS_IPV4, &group_on) {
        Err(source) if interface_addr.is_some() => {
            return Err(SocketError::JoinMulticast {
                domain: IP::Ipv4,
                source,
            });
        }
        joined => note_first_join(IP::Ipv4, joined),
    }

    // Pin multicast egress to the requested interface. Binding to the
    // interface address alone does not reliably select the outgoing
    // interface for multicast: the kernel falls back to the routing table,
    // which can pick a different interface or fail with "no route to host"
    // (for example for interfaces without a multicast route entry).
    if let Some(addr) = interface_addr {
        socket
            .set_multicast_if_v4(&addr)
            .map_err(|source| SocketError::SetMulticastIf {
                domain: IP::Ipv4,
                source,
            })?;
    }

    socket
        .set_multicast_ttl_v4(16)
        .map_err(|source| SocketError::MulticastTtl {
            domain: IP::Ipv4,
            source,
        })?;
    socket
        .set_nonblocking(true)
        .map_err(|source| SocketError::SetNonBlocking {
            domain: IP::Ipv4,
            source,
        })?;
    UdpSocket::from_std(std::net::UdpSocket::from(socket)).map_err(|source| {
        SocketError::UdpSocket {
            domain: IP::Ipv4,
            source,
        }
    })
}

/// Notes the first join of a main socket. An error is no fault here, as in
/// [`Sockets::join_again`]: with no network there is nothing to join, and a family that hears
/// nothing joins again.
fn note_first_join(family: IP, joined: std::io::Result<()>) {
    if let Err(e) = joined {
        match family {
            IP::Ipv4 => tracing::debug!(
                "could not join multicast group on the default interface, continuing: {e}"
            ),
            IP::Ipv6 => tracing::debug!("could not join the multicast group on {family}: {e}"),
        }
    }
}

pub fn socket_v6() -> Result<UdpSocket, SocketError> {
    // Interface index 0 is the default interface.
    socket_v6_in_group(0)
}

/// Opens [`socket_v6`] and joins the multicast group on the interface with the index `group_on`.
fn socket_v6_in_group(group_on: u32) -> Result<UdpSocket, SocketError> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).map_err(|source| {
        SocketError::NewSocket {
            domain: IP::Ipv6,
            source,
        }
    })?;
    socket
        .set_reuse_address(true)
        .map_err(|source| SocketError::ReuseAddress {
            domain: IP::Ipv6,
            source,
        })?;
    // See the IPv4 path: set_reuse_port is best-effort (unimplemented on some
    // platforms, e.g. esp-idf/lwIP), so tolerate a failure here. illumos/
    // Solaris/Cygwin are excluded entirely rather than handled via that
    // fallback -- see the IPv4 path's comment for why.
    #[cfg(all(
        unix,
        not(any(
            target_os = "illumos",
            target_os = "solaris",
            target_os = "cygwin"
        ))
    ))]
    if let Err(e) = socket.set_reuse_port(true) {
        tracing::debug!("set_reuse_port (IPv6) failed, continuing: {e}");
    }
    socket
        .bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, MDNS_PORT)).into())
        .map_err(|source| SocketError::Bind {
            domain: IP::Ipv6,
            source,
        })?;
    socket
        .set_multicast_loop_v6(true)
        .map_err(|source| SocketError::SetMulticastLoop {
            domain: IP::Ipv6,
            source,
        })?;

    note_first_join(IP::Ipv6, socket.join_multicast_v6(&MDNS_IPV6, group_on));

    socket
        .set_nonblocking(true)
        .map_err(|source| SocketError::SetNonBlocking {
            domain: IP::Ipv6,
            source,
        })?;
    UdpSocket::from_std(std::net::UdpSocket::from(socket)).map_err(|source| {
        SocketError::UdpSocket {
            domain: IP::Ipv6,
            source,
        }
    })
}

/// Which interface-specific sends are currently failing, and with what.
///
/// An interface that can never send multicast (e.g. a WireGuard tunnel, which
/// has no MULTICAST flag and answers with ENOKEY) would otherwise log the same
/// error on every round. A failure is reported once, and again only when the
/// error changes.
#[derive(Debug, Default)]
struct SendFailures(Mutex<HashMap<Ipv4Addr, (io::ErrorKind, Option<i32>)>>);

impl SendFailures {
    /// Records a failed send; returns true if it differs from the last one
    /// recorded for this interface and should be logged.
    fn failed(&self, addr: Ipv4Addr, error: &io::Error) -> bool {
        let key = (error.kind(), error.raw_os_error());
        self.0.lock().unwrap().insert(addr, key) != Some(key)
    }

    /// Records a successful send; returns true if the interface was failing.
    fn succeeded(&self, addr: Ipv4Addr) -> bool {
        self.0.lock().unwrap().remove(&addr).is_some()
    }
}

#[derive(Clone, Debug)]
pub struct Sockets {
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    v6_iface: u32,
    interface_sockets_v4: Arc<RwLock<HashMap<Ipv4Addr, Arc<UdpSocket>>>>,
    send_failures_v4: Arc<SendFailures>,
    v4_send_failing: Arc<AtomicBool>,
    v6_send_failing: Arc<AtomicBool>,
    #[cfg(test)]
    refreshes_v4: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    refreshes_v6: Arc<std::sync::atomic::AtomicUsize>,
}

impl Sockets {
    pub fn new(class: IpClass, multicast_interfaces: Vec<Ipv4Addr>) -> Result<Self, SocketError> {
        // Create interface-specific sockets for multi-interface mode
        let mut interface_sockets_v4 = HashMap::new();
        for addr in &multicast_interfaces {
            match socket_v4(Some(*addr)) {
                Ok(socket) => {
                    tracing::debug!("Created interface-specific socket for {}", addr);
                    interface_sockets_v4.insert(*addr, Arc::new(socket));
                }
                Err(e) => {
                    tracing::warn!("Failed to create interface socket for {}: {}", addr, e);
                }
            }
        }
        let interface_sockets_v4 = Arc::new(RwLock::new(interface_sockets_v4));
        let send_failures_v4 = Arc::new(SendFailures::default());

        let sockets = match class {
            IpClass::Auto => {
                let socket = Self {
                    v4: socket_v4(None).ok().map(Arc::new),
                    v6: socket_v6().ok().map(Arc::new),
                    v6_iface: 0,
                    interface_sockets_v4: interface_sockets_v4.clone(),
                    send_failures_v4: send_failures_v4.clone(),
                    v4_send_failing: Arc::new(AtomicBool::new(false)),
                    v6_send_failing: Arc::new(AtomicBool::new(false)),
                    #[cfg(test)]
                    refreshes_v4: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                    #[cfg(test)]
                    refreshes_v6: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                };
                if socket.v4.is_none() && socket.v6.is_none() {
                    return Err(SocketError::CannotBind);
                }
                socket
            }
            _ => Self {
                v4: class
                    .has_v4()
                    .then(|| socket_v4(None).map(Arc::new))
                    .transpose()?,
                v6: class
                    .has_v6()
                    .then(|| socket_v6().map(Arc::new))
                    .transpose()?,
                v6_iface: 0,
                interface_sockets_v4: interface_sockets_v4.clone(),
                send_failures_v4: send_failures_v4.clone(),
                v4_send_failing: Arc::new(AtomicBool::new(false)),
                v6_send_failing: Arc::new(AtomicBool::new(false)),
                #[cfg(test)]
                refreshes_v4: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                #[cfg(test)]
                refreshes_v6: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
        };
        for addr in sockets.get_all_interface_addresses_v4() {
            sockets.join_group_on_main_v4(addr);
        }
        Ok(sockets)
    }

    #[cfg(test)]
    pub(crate) fn from_parts_for_test(
        v4: Option<UdpSocket>,
        v6: Option<(UdpSocket, u32)>,
        multicast_interfaces: Vec<Ipv4Addr>,
    ) -> Self {
        let mut interface_sockets_v4 = HashMap::new();
        for addr in &multicast_interfaces {
            if let Ok(socket) = socket_v4(Some(*addr)) {
                interface_sockets_v4.insert(*addr, Arc::new(socket));
            }
        }
        let (v6, v6_iface) = match v6 {
            Some((socket, iface)) => (Some(Arc::new(socket)), iface),
            None => (None, 0),
        };
        let sockets = Self {
            v4: v4.map(Arc::new),
            v6,
            v6_iface,
            interface_sockets_v4: Arc::new(RwLock::new(interface_sockets_v4)),
            send_failures_v4: Arc::new(SendFailures::default()),
            v4_send_failing: Arc::new(AtomicBool::new(false)),
            v6_send_failing: Arc::new(AtomicBool::new(false)),
            refreshes_v4: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            refreshes_v6: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        for addr in sockets.get_all_interface_addresses_v4() {
            sockets.join_group_on_main_v4(addr);
        }
        sockets
    }

    pub fn v4(&self) -> Option<Arc<UdpSocket>> {
        self.v4.as_ref().map(Arc::clone)
    }

    pub fn v6(&self) -> Option<Arc<UdpSocket>> {
        self.v6.as_ref().map(Arc::clone)
    }

    /// Joins the multicast group on the given interface on the main wildcard
    /// IPv4 socket.
    ///
    /// Group membership is per interface: the wildcard socket initially only
    /// joins the group on the interface of the default route, so multicast
    /// arriving on other interfaces is not delivered to it (except on
    /// platforms with `IP_MULTICAST_ALL` semantics and an existing
    /// system-wide membership). The per-interface sockets cannot take over
    /// reception either, because they are bound to a unicast address and
    /// therefore never match multicast-destined packets. Joining the group
    /// per interface on the wildcard socket makes reception work on all
    /// interfaces.
    fn join_group_on_main_v4(&self, addr: Ipv4Addr) {
        if let Some(v4) = &self.v4 {
            match v4.join_multicast_v4(MDNS_IPV4, addr) {
                Ok(()) => tracing::debug!("joined multicast group on interface {}", addr),
                // Already being a member on this interface (e.g. the default
                // interface joined at socket creation) is not a problem.
                Err(e) => tracing::debug!("could not join multicast group on {}: {}", addr, e),
            }
        }
    }

    /// Leaves the multicast group on the given interface on the main wildcard
    /// IPv4 socket. See [`Self::join_group_on_main_v4`].
    fn leave_group_on_main_v4(&self, addr: Ipv4Addr) {
        if let Some(v4) = &self.v4 {
            if let Err(e) = v4.leave_multicast_v4(MDNS_IPV4, addr) {
                tracing::debug!("could not leave multicast group on {}: {}", addr, e);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn refresh_count(&self, family: IP) -> usize {
        match family {
            IP::Ipv4 => self.refreshes_v4.load(std::sync::atomic::Ordering::Relaxed),
            IP::Ipv6 => self.refreshes_v6.load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// Joins the multicast group again for one address family. The kernel can hold a membership
    /// that no longer receives, so the old one is left first. An error is no fault here: with no
    /// network there is nothing to join.
    ///
    /// Limit: when named IPv4 interfaces are configured, a failed join on one interface is not
    /// retried as long as another IPv4 interface still receives traffic; the application manages
    /// named interfaces through [`crate::DropGuard::add_interface_v4`] and
    /// [`crate::DropGuard::remove_interface_v4`].
    pub fn join_again(&self, family: IP) {
        match family {
            IP::Ipv4 => {
                // Hold the map read lock across main-v4 membership updates so concurrent
                // interface additions and removals serialize with refresh.
                let interfaces = self.interface_sockets_v4.read().unwrap();
                if let Some(v4) = &self.v4 {
                    let left = v4.leave_multicast_v4(MDNS_IPV4, Ipv4Addr::UNSPECIFIED);
                    let joined = v4.join_multicast_v4(MDNS_IPV4, Ipv4Addr::UNSPECIFIED);
                    #[cfg(test)]
                    self.refreshes_v4
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tracing::debug!(?left, ?joined, "joined the multicast group again on IPv4");
                }
                for &addr in interfaces.keys() {
                    self.leave_group_on_main_v4(addr);
                    self.join_group_on_main_v4(addr);
                }
            }
            IP::Ipv6 => {
                if let Some(v6) = &self.v6 {
                    let left = v6.leave_multicast_v6(&MDNS_IPV6, self.v6_iface);
                    let joined = v6.join_multicast_v6(&MDNS_IPV6, self.v6_iface);
                    #[cfg(test)]
                    self.refreshes_v6
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tracing::debug!(?left, ?joined, "joined the multicast group again on IPv6");
                }
            }
        }
    }

    /// Add a new IPv4 interface for multicast operations.
    /// Returns Ok(()) if the socket was successfully created and added.
    pub fn add_interface_v4(&self, addr: Ipv4Addr) -> Result<(), SocketError> {
        // Check if interface already exists
        if self
            .interface_sockets_v4
            .read()
            .unwrap()
            .contains_key(&addr)
        {
            return Ok(());
        }

        // Create the interface-specific socket for sending
        let socket = socket_v4(Some(addr))?;

        let mut unused_socket = None;
        {
            let mut interfaces = self.interface_sockets_v4.write().unwrap();
            // need to recheck since we dropped the lock in between
            match interfaces.entry(addr) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    tracing::info!("Added interface {} for multicast", addr);
                    entry.insert(Arc::new(socket));
                    self.join_group_on_main_v4(addr);
                }
                std::collections::hash_map::Entry::Occupied(_) => {
                    unused_socket = Some(socket);
                }
            }
        }
        drop(unused_socket);
        Ok(())
    }

    /// Remove an IPv4 interface from multicast operations.
    /// Returns true if the interface was found and removed.
    pub fn remove_interface_v4(&self, addr: Ipv4Addr) -> bool {
        let mut interfaces = self.interface_sockets_v4.write().unwrap();

        if let Some(socket) = interfaces.remove(&addr) {
            self.leave_group_on_main_v4(addr);
            drop(interfaces);
            // drop socket outside the lock
            drop(socket);
            self.send_failures_v4.succeeded(addr);
            tracing::info!("Removed interface {} from multicast", addr);

            true
        } else {
            false
        }
    }

    /// Get the socket for a specific IPv4 interface
    pub fn get_interface_socket_v4(&self, addr: Ipv4Addr) -> Option<Arc<UdpSocket>> {
        let interfaces = self.interface_sockets_v4.read().unwrap();
        interfaces.get(&addr).map(Arc::clone)
    }

    /// Get all interface addresses that have sockets
    pub fn get_all_interface_addresses_v4(&self) -> Vec<Ipv4Addr> {
        let interfaces = self.interface_sockets_v4.read().unwrap();
        interfaces.keys().copied().collect()
    }

    pub async fn send_msg(&self, msg: &Message, mode: Mode) -> Sent {
        let bytes = match msg.to_vec() {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!("error serializing mDNS: {}", e);
                return Sent::default();
            }
        };

        match mode {
            Mode::V4 => Sent {
                v4: self.send_v4(&bytes, msg).await,
                v6: false,
            },
            Mode::V6 => Sent {
                v4: false,
                v6: self.send_v6(&bytes, msg, false).await,
            },
            Mode::Any => {
                let has_multi_v4 = !self.interface_sockets_v4.read().unwrap().is_empty();
                if has_multi_v4 {
                    let v4 = self.send_msg_multi_interface_v4(&bytes, msg).await;
                    let v6 = self.send_v6(&bytes, msg, v4).await;
                    Sent { v4, v6 }
                } else if self.send_v4(&bytes, msg).await {
                    Sent {
                        v4: true,
                        v6: false,
                    }
                } else {
                    Sent {
                        v4: false,
                        v6: self.send_v6(&bytes, msg, false).await,
                    }
                }
            }
            Mode::All => {
                let v4 = self.send_v4(&bytes, msg).await;
                let v6 = self.send_v6(&bytes, msg, v4).await;
                Sent { v4, v6 }
            }
        }
    }

    /// Sends a multicast health probe on a single address family.
    ///
    /// When IPv4 is also open, IPv6 send errors are logged at debug level rather than warn so a
    /// host without an IPv6 multicast route does not flood logs.
    pub async fn send_probe(&self, msg: &Message, family: IP) -> bool {
        let bytes = match msg.to_vec() {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!("error serializing mDNS: {}", e);
                return false;
            }
        };
        match family {
            IP::Ipv4 => self.send_v4(&bytes, msg).await,
            IP::Ipv6 => self.send_v6(&bytes, msg, self.v4.is_some()).await,
        }
    }

    async fn send_v4(&self, bytes: &[u8], msg: &Message) -> bool {
        let has_multi_v4 = !self.interface_sockets_v4.read().unwrap().is_empty();
        if has_multi_v4 {
            tracing::debug!(
                "Using multi-interface mode for IPv4 sending, {} interfaces available",
                self.interface_sockets_v4.read().unwrap().len()
            );
            return self.send_msg_multi_interface_v4(bytes, msg).await;
        }
        let Some(v4) = &self.v4 else {
            return false;
        };
        if let Err(e) = v4.send_to(bytes, (MDNS_IPV4, MDNS_PORT)).await {
            if !self.v4_send_failing.swap(true, Ordering::Relaxed) {
                tracing::warn!("error sending mDNS: {}", e);
            } else {
                tracing::debug!("error sending mDNS: {}", e);
            }
            false
        } else {
            self.v4_send_failing.store(false, Ordering::Relaxed);
            tracing::debug!(
                q = msg.queries.len(),
                an = msg.answers.len(),
                ad = msg.additionals.len(),
                "sent {} bytes",
                bytes.len()
            );
            true
        }
    }

    async fn send_v6(&self, bytes: &[u8], msg: &Message, secondary: bool) -> bool {
        let Some(v6) = &self.v6 else {
            return false;
        };
        if let Err(e) = v6.send_to(bytes, (MDNS_IPV6, MDNS_PORT)).await {
            if secondary || self.v6_send_failing.swap(true, Ordering::Relaxed) {
                tracing::debug!("error sending mDNS on IPv6: {}", e);
            } else {
                tracing::warn!("error sending mDNS on IPv6: {}", e);
            }
            false
        } else {
            self.v6_send_failing.store(false, Ordering::Relaxed);
            tracing::debug!(
                q = msg.queries.len(),
                an = msg.answers.len(),
                ad = msg.additionals.len(),
                "sent {} bytes on IPv6",
                bytes.len()
            );
            true
        }
    }

    async fn send_msg_multi_interface_v4(&self, bytes: &[u8], msg: &Message) -> bool {
        let mut sent_count = 0;

        // Send on all IPv4 interface-specific sockets
        let interfaces = self.interface_sockets_v4.read().unwrap().clone();
        for (addr, socket) in interfaces.iter() {
            if let Err(e) = socket.send_to(bytes, (MDNS_IPV4, MDNS_PORT)).await {
                if self.send_failures_v4.failed(*addr, &e) {
                    tracing::error!(
                        "error sending mDNS on interface {}: {} (not repeated while it persists)",
                        addr,
                        e
                    );
                } else {
                    tracing::debug!("error sending mDNS on interface {}: {}", addr, e);
                }
            } else {
                if self.send_failures_v4.succeeded(*addr) {
                    tracing::info!("sending mDNS on interface {} works again", addr);
                }
                tracing::debug!(
                    addr = %addr,
                    q = msg.queries.len(),
                    an = msg.answers.len(),
                    ad = msg.additionals.len(),
                    "sent {} bytes on interface",
                    bytes.len()
                );
                sent_count += 1;
            }
        }

        if sent_count == 0 {
            if !self.v4_send_failing.swap(true, Ordering::Relaxed) {
                tracing::error!(
                    "failed to send mDNS on any IPv4 interface in multi-interface mode"
                );
            } else {
                tracing::debug!(
                    "failed to send mDNS on any IPv4 interface in multi-interface mode"
                );
            }
        } else {
            self.v4_send_failing.store(false, Ordering::Relaxed);
        }
        sent_count > 0
    }
}

#[derive(Debug)]
pub enum Mode {
    V4,
    V6,
    Any,
    All,
}

#[cfg(test)]
pub(crate) fn socket_v6_for_test() -> Option<(UdpSocket, u32)> {
    socket_v6_for_test_on_port(MDNS_PORT)
}

#[cfg(test)]
pub(crate) fn socket_v6_for_test_on_port(port: u16) -> Option<(UdpSocket, u32)> {
    let ifaces = if_addrs::get_if_addrs().unwrap_or_default();
    let mut candidates = Vec::new();
    // Prefer loopback first so macOS (which has fe80::1 on lo0) stays strictly on loopback.
    // On Linux, lo has no link-local IPv6 or ff00::/8 route, so the probe below skips lo and
    // picks an operational interface that can join and route ff02::fb.
    for iface in ifaces.iter().filter(|i| i.is_loopback()) {
        if let Some(idx) = iface.index {
            if !candidates.contains(&idx) {
                candidates.push(idx);
            }
        }
    }
    for iface in ifaces.iter().filter(|i| i.is_oper_up()) {
        if let Some(idx) = iface.index {
            if !candidates.contains(&idx) {
                candidates.push(idx);
            }
        }
    }
    candidates.push(0);

    for idx in candidates {
        let Ok(socket) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) else {
            continue;
        };
        if socket.set_reuse_address(true).is_err() {
            continue;
        }
        #[cfg(unix)]
        let _ = socket.set_reuse_port(true);
        if socket
            .bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())
            .is_err()
        {
            continue;
        }
        if socket.set_multicast_loop_v6(true).is_err() {
            continue;
        }
        if socket.set_multicast_if_v6(idx).is_err() {
            continue;
        }
        if socket.join_multicast_v6(&MDNS_IPV6, idx).is_err() {
            continue;
        }
        // Probe kernel routing to ff02::fb without sending a packet on the wire.
        let Ok(probe) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) else {
            continue;
        };
        if probe.set_multicast_if_v6(idx).is_err() {
            continue;
        }
        let target = std::net::SocketAddrV6::new(MDNS_IPV6, MDNS_PORT, 0, idx);
        if probe.connect(&target.into()).is_err() {
            continue;
        }
        if socket.set_nonblocking(true).is_err() {
            continue;
        }
        if let Ok(udp) = UdpSocket::from_std(std::net::UdpSocket::from(socket)) {
            return Some((udp, idx));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing::instrument::WithSubscriber;
    use tracing::Level;
    use tracing_subscriber::layer::SubscriberExt;

    struct WarnCounter(Arc<AtomicUsize>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for WarnCounter {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if *event.metadata().level() <= Level::WARN {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    async fn failing_v6_socket() -> UdpSocket {
        // An IPv4 socket rejects an IPv6 destination on every OS regardless of routing.
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind v4")
    }

    #[tokio::test]
    async fn mode_all_logs_secondary_v6_error_at_debug_not_warn() {
        let msg = Message::new(0, MessageType::Response, OpCode::Query);

        let dual = Sockets::from_parts_for_test(
            Some(socket_v4(None).expect("v4 socket")),
            Some((failing_v6_socket().await, 0)),
            Vec::new(),
        );
        let warns = Arc::new(AtomicUsize::new(0));
        let sub = tracing_subscriber::Registry::default().with(WarnCounter(warns.clone()));
        let sent = dual.send_msg(&msg, Mode::All).with_subscriber(sub).await;
        assert_eq!(
            sent,
            Sent {
                v4: true,
                v6: false
            }
        );
        assert_eq!(
            warns.load(Ordering::Relaxed),
            0,
            "secondary IPv6 send failure must not warn when IPv4 succeeded"
        );
        let probe_warns = Arc::new(AtomicUsize::new(0));
        let probe_sub =
            tracing_subscriber::Registry::default().with(WarnCounter(probe_warns.clone()));
        assert!(
            !dual
                .send_probe(&msg, IP::Ipv6)
                .with_subscriber(probe_sub)
                .await
        );
        assert_eq!(
            probe_warns.load(Ordering::Relaxed),
            0,
            "secondary IPv6 probe failure must not warn when IPv4 is open"
        );

        let v6_only =
            Sockets::from_parts_for_test(None, Some((failing_v6_socket().await, 0)), Vec::new());
        let warns_only = Arc::new(AtomicUsize::new(0));
        let sub_only =
            tracing_subscriber::Registry::default().with(WarnCounter(warns_only.clone()));
        let sent_only = v6_only
            .send_msg(&msg, Mode::All)
            .with_subscriber(sub_only)
            .await;
        assert_eq!(
            sent_only,
            Sent {
                v4: false,
                v6: false
            }
        );
        assert_eq!(
            warns_only.load(Ordering::Relaxed),
            1,
            "IPv6 send failure must still warn when no IPv4 send succeeded"
        );
        let v6_only_probe =
            Sockets::from_parts_for_test(None, Some((failing_v6_socket().await, 0)), Vec::new());
        let probe_warns_only = Arc::new(AtomicUsize::new(0));
        let probe_sub_only =
            tracing_subscriber::Registry::default().with(WarnCounter(probe_warns_only.clone()));
        assert!(
            !v6_only_probe
                .send_probe(&msg, IP::Ipv6)
                .with_subscriber(probe_sub_only)
                .await
        );
        assert_eq!(
            probe_warns_only.load(Ordering::Relaxed),
            1,
            "IPv6 probe failure must still warn when IPv4 is not open"
        );
    }

    /// A start with no network has no interface to join the group on. The sockets open with no
    /// WARN, and the refresh of a silent family joins the group when an interface is there.
    #[tokio::test]
    async fn a_first_join_that_fails_is_made_later() {
        let warns = Arc::new(AtomicUsize::new(0));
        let subscriber = tracing_subscriber::Registry::default().with(WarnCounter(warns.clone()));
        // No interface of this machine has this address (RFC 5737) or this index.
        let (v4, v6) = tracing::subscriber::with_default(subscriber, || {
            (
                socket_v4_in_group(None, Ipv4Addr::new(192, 0, 2, 1)),
                socket_v6_in_group(u32::MAX),
            )
        });
        let v4 = v4.expect("the IPv4 socket opens with no group");
        match v6 {
            Ok(_) => {}
            // The host has no IPv6 at all, so there is no socket to open.
            Err(SocketError::NewSocket { .. }) => {
                eprintln!("skipping the IPv6 part: this host opens no IPv6 socket")
            }
            Err(error) => panic!("the IPv6 socket opens with no group: {error}"),
        }
        let is_member = |sockets: &Sockets| {
            let v4 = sockets.v4().expect("the IPv4 socket");
            // A leave succeeds for a member only.
            v4.leave_multicast_v4(MDNS_IPV4, Ipv4Addr::UNSPECIFIED)
                .is_ok()
        };
        let sockets = Sockets::from_parts_for_test(Some(v4), None, Vec::new());

        let at_the_start = is_member(&sockets);
        sockets.join_again(IP::Ipv4);

        assert_eq!(
            (at_the_start, is_member(&sockets)),
            (false, true),
            "in the group at the start, and after the refresh"
        );
        assert_eq!(warns.load(Ordering::Relaxed), 0, "WARNs at the start");
    }

    /// An interface socket works for 1 interface, so it is of no use when that interface is not
    /// there.
    #[tokio::test]
    async fn an_interface_socket_needs_its_group() {
        let refused = socket_v4_in_group(Some(Ipv4Addr::LOCALHOST), Ipv4Addr::new(192, 0, 2, 1));
        assert!(
            matches!(refused, Err(SocketError::JoinMulticast { .. })),
            "the join of an interface socket failed: {refused:?}"
        );
    }

    /// A query goes out on 1 family. When IPv4 cannot send it, IPv6 does.
    #[tokio::test]
    async fn a_query_that_ipv4_cannot_send_goes_out_on_ipv6() {
        let Some(v6) = socket_v6_for_test() else {
            eprintln!("skipping test: no IPv6 multicast interface available");
            return;
        };
        let msg = Message::new(0, MessageType::Query, OpCode::Query);
        // A socket for IPv6 only rejects an IPv4 destination on every OS.
        let failing_v4 = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).expect("v6");
        failing_v4.set_only_v6(true).expect("IPv6 only");
        failing_v4.set_nonblocking(true).expect("nonblocking");
        let failing_v4 = UdpSocket::from_std(std::net::UdpSocket::from(failing_v4));
        let sockets = Sockets::from_parts_for_test(
            Some(failing_v4.expect("an IPv6 socket")),
            Some(v6),
            Vec::new(),
        );

        let sent = sockets.send_msg(&msg, Mode::Any).await;

        assert_eq!(
            sent,
            Sent {
                v4: false,
                v6: true
            }
        );
    }

    #[tokio::test]
    async fn repeated_send_failures_log_once_until_recovery() {
        let msg = Message::new(0, MessageType::Response, OpCode::Query);
        let ok_bytes = msg.to_vec().expect("encode mDNS");
        // Exceeds the maximum IPv4 UDP datagram size, so send_to fails on every OS.
        let oversized = vec![0u8; 70_000];

        // Default IPv4: 3 consecutive failures log once, recovery resets the state, next failure logs again.
        let v4 = Sockets::from_parts_for_test(Some(socket_v4(None).expect("v4")), None, Vec::new());
        let v4_warns = Arc::new(AtomicUsize::new(0));
        let v4_sub = tracing_subscriber::Registry::default().with(WarnCounter(v4_warns.clone()));
        async {
            for _ in 0..3 {
                assert!(!v4.send_v4(&oversized, &msg).await);
            }
            assert_eq!(
                v4_warns.load(Ordering::Relaxed),
                1,
                "repeated IPv4 send failures must warn only on state change"
            );
            assert!(v4.send_v4(&ok_bytes, &msg).await);
            assert!(!v4.send_v4(&oversized, &msg).await);
            assert_eq!(
                v4_warns.load(Ordering::Relaxed),
                2,
                "a new IPv4 outage after a successful send must warn again"
            );
        }
        .with_subscriber(v4_sub)
        .await;

        // Multi-interface IPv4: 3 consecutive failures emit 1 per-interface + 1 summary error, not 6.
        let multi = Sockets::from_parts_for_test(
            Some(socket_v4(None).expect("v4")),
            None,
            vec![Ipv4Addr::LOCALHOST],
        );
        let multi_errs = Arc::new(AtomicUsize::new(0));
        let multi_sub =
            tracing_subscriber::Registry::default().with(WarnCounter(multi_errs.clone()));
        async {
            for _ in 0..3 {
                assert!(!multi.send_msg_multi_interface_v4(&oversized, &msg).await);
            }
            assert_eq!(
                multi_errs.load(Ordering::Relaxed),
                2,
                "repeated multi-interface failures must log once per interface plus summary"
            );
            assert!(multi.send_msg_multi_interface_v4(&ok_bytes, &msg).await);
            assert!(!multi.send_msg_multi_interface_v4(&oversized, &msg).await);
            assert_eq!(
                multi_errs.load(Ordering::Relaxed),
                4,
                "a new multi-interface outage after recovery must log again"
            );
        }
        .with_subscriber(multi_sub)
        .await;

        // Primary IPv6: 3 consecutive failures log once.
        let v6_only =
            Sockets::from_parts_for_test(None, Some((failing_v6_socket().await, 0)), Vec::new());
        let v6_warns = Arc::new(AtomicUsize::new(0));
        let v6_sub = tracing_subscriber::Registry::default().with(WarnCounter(v6_warns.clone()));
        async {
            for _ in 0..3 {
                assert!(!v6_only.send_v6(&ok_bytes, &msg, false).await);
            }
            assert_eq!(
                v6_warns.load(Ordering::Relaxed),
                1,
                "repeated primary IPv6 send failures must warn only on state change"
            );
        }
        .with_subscriber(v6_sub)
        .await;
    }

    /// Removing an interface must not race with `join_again` and leave a stale group membership
    /// behind on the main wildcard IPv4 socket.
    #[test]
    fn a_removed_interface_is_not_rejoined_by_refresh() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let _entered = rt.enter();
        let sockets = Sockets::new(IpClass::V4Only, Vec::new()).expect("v4 socket");
        let v4 = sockets.v4().expect("v4 socket");

        // Ensure loopback is not already joined via the default route before the test begins.
        let _ = v4.leave_multicast_v4(MDNS_IPV4, Ipv4Addr::LOCALHOST);
        assert!(
            v4.leave_multicast_v4(MDNS_IPV4, Ipv4Addr::LOCALHOST)
                .is_err(),
            "loopback should not be a member before adding the interface"
        );

        let iterations = 2_000usize;
        let mut leaked = 0usize;
        let barrier = Arc::new(std::sync::Barrier::new(2));

        let sockets_bg = sockets.clone();
        let barrier_bg = barrier.clone();
        let handle = std::thread::spawn(move || {
            for _ in 0..iterations {
                barrier_bg.wait();
                sockets_bg.join_again(IP::Ipv4);
                barrier_bg.wait();
            }
        });

        for i in 0..iterations {
            sockets
                .add_interface_v4(Ipv4Addr::LOCALHOST)
                .expect("add loopback interface");
            // Hold a clone of the interface socket, just as the per-interface receiver task does
            // in guardian::guardian, so remove_interface_v4 drops only its Arc reference before
            // calling leave_group_on_main_v4.
            let _held = sockets.get_interface_socket_v4(Ipv4Addr::LOCALHOST);
            barrier.wait();
            // Sweep removal across the time join_again takes on the default interface so it
            // overlaps the per-interface leave/join window on the unlocked implementation.
            let stagger = std::time::Duration::from_micros((i % 32) as u64);
            let start = std::time::Instant::now();
            while start.elapsed() < stagger {
                std::hint::spin_loop();
            }
            assert!(sockets.remove_interface_v4(Ipv4Addr::LOCALHOST));
            barrier.wait();
            drop(_held);
            if v4
                .leave_multicast_v4(MDNS_IPV4, Ipv4Addr::LOCALHOST)
                .is_ok()
            {
                leaked += 1;
            }
        }
        handle.join().expect("refresh thread");
        assert_eq!(
            leaked, 0,
            "removed interface 127.0.0.1 was rejoined by refresh in {leaked} of {iterations} rounds"
        );
    }

    #[test]
    fn repeated_send_failures_are_reported_once() {
        let failures = SendFailures::default();
        let tunnel = Ipv4Addr::new(10, 99, 99, 132);
        let enokey = || io::Error::from_raw_os_error(126);

        assert!(failures.failed(tunnel, &enokey()));
        assert!(!failures.failed(tunnel, &enokey()));
        // a different error on the same interface is reported again
        assert!(failures.failed(tunnel, &io::Error::from_raw_os_error(101)));

        assert!(failures.succeeded(tunnel));
        assert!(!failures.succeeded(tunnel));
        // and a failure after recovering counts as new
        assert!(failures.failed(tunnel, &enokey()));
    }

    #[test]
    fn interfaces_are_tracked_separately() {
        let failures = SendFailures::default();
        let error = io::Error::from_raw_os_error(126);
        assert!(failures.failed(Ipv4Addr::new(10, 0, 0, 1), &error));
        assert!(failures.failed(Ipv4Addr::new(10, 0, 0, 2), &error));
    }
}
