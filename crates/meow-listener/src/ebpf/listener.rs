//! Internal token listeners and the userspace flow handling behind
//! them: accept → recover original destination from the BPF maps →
//! tunnel (or DNS relay). One listener set per scope (local/shared),
//! each on its own random port, mirroring upstream's separate
//! internal listeners so token lookups never cross scopes.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use meow_common::{ConnType, InboundRouteOverride, Metadata, Network};
use meow_config::ebpf_listener::EbpfDnsMode;
use meow_tunnel::Tunnel;
use tokio::io::unix::AsyncFd;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use super::abi::{
    SharedListenerKey, SharedOriginalKey, SharedOriginalValue, SharedTokenValue, PROTO_TCP,
    PROTO_UDP,
};
use super::backend::{CgroupBackend, SharedBackend};

/// Which data plane a listener set serves.
#[derive(Clone)]
pub(crate) enum Scope {
    Local(Arc<CgroupBackend>),
    Shared(Arc<SharedBackend>),
}

impl Scope {
    fn label(&self) -> &'static str {
        match self {
            Scope::Local(_) => "local",
            Scope::Shared(_) => "shared",
        }
    }
}

/// Shared flow keys currently owned by a live userspace flow; the
/// janitor must not sweep these however idle the BPF timestamps look.
pub(crate) type ActiveFlows = Arc<Mutex<HashSet<Vec<u8>>>>;

pub(crate) struct ListenerCtx {
    pub tunnel: Tunnel,
    pub name: String,
    pub route_override: Option<Arc<InboundRouteOverride>>,
    pub dns_mode: EbpfDnsMode,
    pub dns_listen: Option<SocketAddr>,
    pub udp_timeout: Duration,
    pub scope: Scope,
    /// Local backend for self-bypass registration of relay sockets
    /// (present whenever the local scope runs, even for shared flows
    /// whose DNS relay socket would otherwise be captured locally).
    pub local_backend: Option<Arc<CgroupBackend>>,
    pub active_flows: ActiveFlows,
}

impl ListenerCtx {
    fn dns_hijack(&self, destination: SocketAddr) -> bool {
        self.dns_mode != EbpfDnsMode::Off && destination.port() == 53
    }

    fn metadata(
        &self,
        network: Network,
        client: SocketAddr,
        destination: SocketAddr,
        in_port: u16,
    ) -> Metadata {
        let mut metadata = Metadata {
            network,
            conn_type: ConnType::Ebpf,
            src_ip: Some(client.ip()),
            src_port: client.port(),
            dst_ip: Some(destination.ip()),
            dst_port: destination.port(),
            in_name: self.name.clone().into(),
            in_port,
            ..Metadata::default()
        };
        if let Some(ov) = &self.route_override {
            ov.apply(&mut metadata);
        }
        if let Some(domain) = self
            .tunnel
            .resolver()
            .reverse_lookup(destination.ip())
            .filter(|d| meow_common::is_valid_host(d))
        {
            metadata.host = domain;
        }
        metadata
    }
}

fn setsockopt_int(fd: RawFd, level: i32, name: i32, value: i32) {
    // SAFETY: plain int sockopt.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&value as *const i32).cast(),
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        // IP_TRANSPARENT needs CAP_NET_ADMIN; upstream ignores the
        // failure too — the token routes make wildcard delivery work
        // without it in the common case.
        debug!(
            "ebpf: setsockopt level={level} name={name}: {}",
            io::Error::last_os_error()
        );
    }
}

fn make_socket(v6: bool, udp: bool) -> io::Result<socket2::Socket> {
    let domain = if v6 {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let (ty, protocol) = if udp {
        (socket2::Type::DGRAM, socket2::Protocol::UDP)
    } else {
        (socket2::Type::STREAM, socket2::Protocol::TCP)
    };
    let socket = socket2::Socket::new(domain, ty, Some(protocol))?;
    let fd = socket.as_raw_fd();
    if v6 {
        setsockopt_int(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1);
        setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1);
        if udp {
            setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1);
        }
    } else {
        setsockopt_int(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1);
        if udp {
            setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1);
        }
    }
    Ok(socket)
}

fn wildcard(v6: bool, port: u16) -> SocketAddr {
    if v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    }
}

/// A UDP endpoint with pktinfo receive / token-source send, driven
/// through `AsyncFd` because tokio's `UdpSocket` cannot do recvmsg
/// control messages.
pub(crate) struct UdpEndpoint {
    fd: AsyncFd<OwnedFd>,
    v6: bool,
}

impl UdpEndpoint {
    fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Receive one datagram: payload length, client, token address the
    /// packet was addressed to.
    async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, IpAddr)> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|fd| recvmsg_pktinfo(fd.as_raw_fd(), buf, self.v6)) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    /// Send a reply to `client` with `token` as the source address
    /// (pktinfo), so the cgroup recvmsg hook / shared egress classifier
    /// can rewrite it back to the original destination.
    fn send_reply(&self, payload: &[u8], token: IpAddr, client: SocketAddr) -> io::Result<()> {
        sendmsg_pktinfo(self.raw_fd(), payload, token, client)
    }
}

fn sockaddr_storage(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: zeroed storage, fields written per family below.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(v4) => {
            let sin = &mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in;
            // SAFETY: storage is large enough for sockaddr_in.
            unsafe {
                (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                (*sin).sin_port = v4.port().to_be();
                (*sin).sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            }
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            let sin6 = &mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6;
            // SAFETY: storage is large enough for sockaddr_in6.
            unsafe {
                (*sin6).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*sin6).sin6_port = v6.port().to_be();
                (*sin6).sin6_addr.s6_addr = v6.ip().octets();
                (*sin6).sin6_scope_id = v6.scope_id();
            }
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    };
    (storage, len)
}

fn parse_sockaddr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match storage.ss_family as i32 {
        libc::AF_INET => {
            // SAFETY: family says sockaddr_in.
            let sin =
                unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))),
                u16::from_be(sin.sin_port),
            ))
        }
        libc::AF_INET6 => {
            // SAFETY: family says sockaddr_in6.
            let sin6 = unsafe {
                &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in6)
            };
            Some(canonical(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)),
                u16::from_be(sin6.sin6_port),
            )))
        }
        _ => None,
    }
}

fn recvmsg_pktinfo(fd: RawFd, buf: &mut [u8], v6: bool) -> io::Result<(usize, SocketAddr, IpAddr)> {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = [0u8; 256];
    // SAFETY: msghdr points at the stack buffers above for the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&mut storage as *mut libc::sockaddr_storage).cast();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = control.len();
    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let client = parse_sockaddr(&storage)
        .ok_or_else(|| io::Error::other("ebpf UDP: unknown client address family"))?;
    let token =
        parse_pktinfo(&msg, v6).ok_or_else(|| io::Error::other("ebpf UDP: packet info missing"))?;
    Ok((n as usize, client, token.to_canonical()))
}

fn parse_pktinfo(msg: &libc::msghdr, v6: bool) -> Option<IpAddr> {
    // SAFETY: msg_control/controllen describe the control buffer the
    // kernel filled; CMSG iteration stays inside it.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(msg);
        while !cmsg.is_null() {
            let level = (*cmsg).cmsg_level;
            let ty = (*cmsg).cmsg_type;
            let data = libc::CMSG_DATA(cmsg);
            if !v6 && level == libc::IPPROTO_IP && ty == libc::IP_PKTINFO {
                // struct in_pktinfo { ifindex, spec_dst, addr } — the
                // destination the packet was addressed to is `addr`.
                let pktinfo = &*(data as *const libc::in_pktinfo);
                return Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    pktinfo.ipi_addr.s_addr,
                ))));
            }
            if v6 && level == libc::IPPROTO_IPV6 && ty == libc::IPV6_PKTINFO {
                let pktinfo = &*(data as *const libc::in6_pktinfo);
                return Some(IpAddr::V6(Ipv6Addr::from(pktinfo.ipi6_addr.s6_addr)));
            }
            cmsg = libc::CMSG_NXTHDR(msg, cmsg);
        }
    }
    None
}

fn sendmsg_pktinfo(fd: RawFd, payload: &[u8], token: IpAddr, client: SocketAddr) -> io::Result<()> {
    let (storage, len) = sockaddr_storage(client);
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut control = [0u8; 128];
    // SAFETY: msghdr/control built below stay valid for the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&storage as *const libc::sockaddr_storage)
        .cast_mut()
        .cast();
    msg.msg_namelen = len;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = control.len();
    // SAFETY: control buffer is large enough for one pktinfo cmsg.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("ebpf UDP reply: no cmsg space"));
        }
        match token.to_canonical() {
            IpAddr::V4(v4) => {
                (*cmsg).cmsg_level = libc::IPPROTO_IP;
                (*cmsg).cmsg_type = libc::IP_PKTINFO;
                (*cmsg).cmsg_len =
                    libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as usize;
                let pktinfo = &mut *(libc::CMSG_DATA(cmsg) as *mut libc::in_pktinfo);
                pktinfo.ipi_ifindex = 0;
                // ipi_spec_dst is the source address on send.
                pktinfo.ipi_spec_dst.s_addr = u32::from_ne_bytes(v4.octets());
                pktinfo.ipi_addr.s_addr = 0;
                msg.msg_controllen =
                    libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as u32) as usize;
            }
            IpAddr::V6(v6) => {
                (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
                (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
                (*cmsg).cmsg_len =
                    libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as u32) as usize;
                let pktinfo = &mut *(libc::CMSG_DATA(cmsg) as *mut libc::in6_pktinfo);
                pktinfo.ipi6_addr.s6_addr = v6.octets();
                pktinfo.ipi6_ifindex = 0;
                msg.msg_controllen =
                    libc::CMSG_SPACE(std::mem::size_of::<libc::in6_pktinfo>() as u32) as usize;
            }
        }
        let n = libc::sendmsg(fd, &msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// The internal sockets of one scope, before loops are spawned.
pub(crate) struct InternalSockets {
    pub port: u16,
    tcp: Vec<(bool, TcpListener)>,
    udp: Vec<Arc<UdpEndpoint>>,
}

impl InternalSockets {
    /// Bind wildcard TCP/UDP (v4 always, v6 when `ipv6`) on one shared
    /// random port.
    pub(crate) fn bind(enable_tcp: bool, enable_udp: bool, ipv6: bool) -> Result<Self, String> {
        let mut last_err = String::new();
        for _attempt in 0..16 {
            match Self::bind_once(enable_tcp, enable_udp, ipv6, 0) {
                Ok(sockets) => return Ok(sockets),
                Err(e) => last_err = e,
            }
        }
        Err(format!("bind eBPF internal listener sockets: {last_err}"))
    }

    fn bind_once(
        enable_tcp: bool,
        enable_udp: bool,
        ipv6: bool,
        _port: u16,
    ) -> Result<Self, String> {
        let mut port = 0u16;
        let mut tcp = Vec::new();
        let mut udp = Vec::new();
        for v6 in [false, true] {
            if v6 && !ipv6 {
                continue;
            }
            if enable_tcp {
                let socket = make_socket(v6, false)
                    .map_err(|e| format!("create internal TCP socket: {e}"))?;
                socket
                    .bind(&wildcard(v6, port).into())
                    .map_err(|e| format!("bind internal TCP socket: {e}"))?;
                socket
                    .listen(1024)
                    .map_err(|e| format!("listen internal TCP socket: {e}"))?;
                if port == 0 {
                    port = socket
                        .local_addr()
                        .ok()
                        .and_then(|a| a.as_socket())
                        .map(|a| a.port())
                        .ok_or("internal TCP socket has no local port")?;
                }
                socket
                    .set_nonblocking(true)
                    .map_err(|e| format!("internal TCP socket nonblocking: {e}"))?;
                let listener = TcpListener::from_std(socket.into())
                    .map_err(|e| format!("internal TCP listener: {e}"))?;
                tcp.push((v6, listener));
            }
            if enable_udp {
                let socket = make_socket(v6, true)
                    .map_err(|e| format!("create internal UDP socket: {e}"))?;
                let _ = socket.set_recv_buffer_size(1 << 20);
                socket
                    .bind(&wildcard(v6, port).into())
                    .map_err(|e| format!("bind internal UDP socket: {e}"))?;
                if port == 0 {
                    port = socket
                        .local_addr()
                        .ok()
                        .and_then(|a| a.as_socket())
                        .map(|a| a.port())
                        .ok_or("internal UDP socket has no local port")?;
                }
                socket
                    .set_nonblocking(true)
                    .map_err(|e| format!("internal UDP socket nonblocking: {e}"))?;
                // SAFETY: socket owns this fd; into_raw_fd transfers it.
                let owned = unsafe { OwnedFd::from_raw_fd(socket.into_raw_fd()) };
                // SAFETY: owned is a nonblocking UDP socket fd that
                // stays open inside the AsyncFd for its whole life.
                let endpoint = unsafe { AsyncFd::register(owned) }
                    .map_err(|e| format!("internal UDP endpoint: {e}"))?;
                udp.push(Arc::new(UdpEndpoint { fd: endpoint, v6 }));
            }
        }
        if port == 0 {
            return Err("no internal listener socket was created".into());
        }
        Ok(Self { port, tcp, udp })
    }

    /// Register every internal socket with the cgroup self-bypass map
    /// (UDP sends would otherwise be re-captured by sendmsg hooks).
    pub(crate) fn register_self_bypass(&self, backend: &CgroupBackend) {
        for (_, listener) in &self.tcp {
            backend.register_self_bypass(listener.as_fd());
        }
        for endpoint in &self.udp {
            backend.register_self_bypass(endpoint.fd.as_fd());
        }
    }

    /// Spawn accept/recv loops; returns their task handles.
    pub(crate) fn spawn(self, ctx: &Arc<ListenerCtx>) -> Vec<JoinHandle<()>> {
        let port = self.port;
        let udp_endpoints = Arc::new(self.udp);
        let mut tasks = Vec::new();
        for (_v6, listener) in self.tcp {
            let ctx = Arc::clone(ctx);
            tasks.push(tokio::spawn(async move {
                accept_loop(listener, ctx, port).await;
            }));
        }
        for endpoint in udp_endpoints.iter() {
            let ctx = Arc::clone(ctx);
            let endpoints = Arc::clone(&udp_endpoints);
            let endpoint = Arc::clone(endpoint);
            tasks.push(tokio::spawn(async move {
                udp_loop(endpoint, endpoints, ctx, port).await;
            }));
        }
        tasks
    }
}

fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn reply_endpoint(endpoints: &[Arc<UdpEndpoint>], token: IpAddr) -> Option<&UdpEndpoint> {
    let want_v6 = token.to_canonical().is_ipv6();
    endpoints
        .iter()
        .find(|e| e.v6 == want_v6)
        .map(std::convert::AsRef::as_ref)
}

async fn accept_loop(listener: TcpListener, ctx: Arc<ListenerCtx>, port: u16) {
    loop {
        match listener.accept().await {
            Ok((stream, client)) => {
                let ctx = Arc::clone(&ctx);
                tokio::spawn(async move {
                    handle_tcp(stream, canonical(client), ctx, port).await;
                });
            }
            Err(e) => {
                warn!("ebpf {}: accept internal TCP: {e}", ctx.scope.label());
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_tcp(
    stream: tokio::net::TcpStream,
    client: SocketAddr,
    ctx: Arc<ListenerCtx>,
    port: u16,
) {
    let Ok(token) = stream.local_addr() else {
        return;
    };
    let token = canonical(token);
    let (destination, shared_flow) = match &ctx.scope {
        Scope::Local(backend) => (backend.take_tcp_original(token), None),
        Scope::Shared(backend) => match backend.lookup_original(PROTO_TCP, client, token) {
            Some((dst, key, value)) => (Some(dst), Some((key, value))),
            None => (None, None),
        },
    };
    let Some(destination) = destination else {
        debug!(
            "ebpf {}: TCP {client} -> token {token} has no original destination; closing",
            ctx.scope.label()
        );
        return;
    };
    // Pin shared flow against the janitor for the connection's life,
    // and release both map halves when it ends (upstream releases on
    // conn close with a short grace; immediate release can only lose
    // late egress rewrites for a socket that is already gone).
    let flow_guard = shared_flow
        .as_ref()
        .map(|(key, _)| FlowGuard::new(Arc::clone(&ctx.active_flows), key.to_bytes()));
    if ctx.dns_hijack(destination) {
        relay_tcp_dns(stream, &ctx).await;
    } else {
        let metadata = ctx.metadata(Network::Tcp, client, destination, port);
        meow_tunnel::route_inbound_tcp_owned(ctx.tunnel.inner(), stream, metadata, &[]).await;
    }
    if let (Scope::Shared(backend), Some((key, value))) = (&ctx.scope, &shared_flow) {
        backend.delete_flow(key, value);
    }
    drop(flow_guard);
}

/// RAII pin in the active-flow set.
struct FlowGuard {
    active: ActiveFlows,
    key: Vec<u8>,
}

impl FlowGuard {
    fn new(active: ActiveFlows, key: Vec<u8>) -> Self {
        if let Ok(mut set) = active.lock() {
            set.insert(key.clone());
        }
        Self { active, key }
    }
}

impl Drop for FlowGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.active.lock() {
            set.remove(&self.key);
        }
    }
}

type UdpFlowKey = (SocketAddr, SocketAddr, IpAddr);

async fn udp_loop(
    endpoint: Arc<UdpEndpoint>,
    endpoints: Arc<Vec<Arc<UdpEndpoint>>>,
    ctx: Arc<ListenerCtx>,
    port: u16,
) {
    let mut flows: HashMap<UdpFlowKey, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, client, token_addr) = match endpoint.recv(&mut buf).await {
            Ok(received) => received,
            Err(e) => {
                warn!("ebpf {}: recv internal UDP: {e}", ctx.scope.label());
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if n == 0 {
            continue;
        }
        let payload = buf[..n].to_vec();
        let token = SocketAddr::new(token_addr, port);
        let (destination, shared_flow) = match &ctx.scope {
            Scope::Local(backend) => (backend.udp_original(token), None),
            Scope::Shared(backend) => match backend.lookup_original(PROTO_UDP, client, token) {
                Some((dst, key, value)) => (Some(dst), Some((key, value))),
                None => (None, None),
            },
        };
        let Some(destination) = destination else {
            debug!(
                "ebpf {}: UDP {client} -> token {token} has no original destination; dropping",
                ctx.scope.label()
            );
            continue;
        };
        if ctx.dns_hijack(destination) {
            let ctx = Arc::clone(&ctx);
            let endpoints = Arc::clone(&endpoints);
            tokio::spawn(async move {
                relay_udp_dns(payload, client, token_addr, &endpoints, &ctx).await;
            });
            continue;
        }
        let key: UdpFlowKey = (client, destination, token_addr);
        let payload = match flows.get(&key) {
            Some(sender) => match sender.try_send(payload) {
                Ok(()) => continue,
                Err(e) => {
                    flows.remove(&key);
                    e.into_inner()
                }
            },
            None => payload,
        };
        let (sender, receiver) = mpsc::channel::<Vec<u8>>(64);
        if sender.try_send(payload).is_err() {
            continue;
        }
        flows.insert(key, sender);
        let ctx = Arc::clone(&ctx);
        let endpoints = Arc::clone(&endpoints);
        tokio::spawn(async move {
            udp_flow(
                receiver,
                client,
                destination,
                token_addr,
                shared_flow,
                endpoints,
                ctx,
                port,
            )
            .await;
        });
        // Opportunistic table hygiene: closed flow senders are
        // removed on next packet; bound the map if clients churn.
        if flows.len() > 8192 {
            flows.retain(|_, sender| !sender.is_closed());
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn udp_flow(
    mut receiver: mpsc::Receiver<Vec<u8>>,
    client: SocketAddr,
    destination: SocketAddr,
    token_addr: IpAddr,
    shared_flow: Option<(SharedListenerKey, SharedOriginalValue)>,
    endpoints: Arc<Vec<Arc<UdpEndpoint>>>,
    ctx: Arc<ListenerCtx>,
    port: u16,
) {
    let flow_guard = shared_flow
        .as_ref()
        .map(|(key, _)| FlowGuard::new(Arc::clone(&ctx.active_flows), key.to_bytes()));
    let mut metadata = ctx.metadata(Network::Udp, client, destination, port);
    let inner = ctx.tunnel.inner();
    if matches!(
        inner.pre_handle_metadata(&mut metadata),
        meow_tunnel::PreHandleVerdict::Drop
    ) {
        return;
    }
    inner.pre_resolve(&mut metadata).await;
    let probed = inner.resolve_udp_dst(&mut metadata).await;
    let resolved = match probed {
        Some(target) => Some(target),
        None => inner.resolve_proxy_flow(&mut metadata).await,
    };
    let Some(meow_tunnel::ResolvedTarget {
        adapter: proxy,
        rule_name,
        rule_payload,
        route: _route,
    }) = resolved
    else {
        debug!(
            "ebpf {}: no rule for UDP {client} -> {destination}",
            ctx.scope.label()
        );
        return;
    };
    let dst_addr = if proxy.adapter_type() == meow_common::AdapterType::Dns {
        metadata.dns_udp_dst(Some(destination))
    } else {
        let Some(dst_ip) = metadata.dst_ip else {
            debug!(
                "ebpf {}: UDP destination unresolved for {destination}",
                ctx.scope.label()
            );
            return;
        };
        SocketAddr::new(dst_ip, metadata.dst_port)
    };
    info!(
        "UDP {client} --> {destination} match {} using {} (ebpf {})",
        meow_tunnel::MatchedRule::new(&rule_name, &rule_payload, proxy.name()),
        meow_tunnel::UsingProxy::new(proxy.as_ref(), &metadata),
        ctx.scope.label()
    );
    let conn: Arc<dyn meow_common::ProxyPacketConn> = match inner
        .dial_udp_routed(proxy.as_ref(), &metadata, &rule_name, &rule_payload)
        .await
    {
        Ok(conn) => Arc::from(conn),
        Err(e) => {
            debug!(
                "ebpf {}: dial UDP via {}: {e}",
                ctx.scope.label(),
                proxy.name()
            );
            return;
        }
    };
    drop(_route);
    let idle = ctx.udp_timeout;
    let mut reply_buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            packet = receiver.recv() => {
                let Some(packet) = packet else { break };
                if let Err(e) = conn.write_packet(&packet, &dst_addr).await {
                    debug!("ebpf {}: UDP write to {dst_addr}: {e}", ctx.scope.label());
                    break;
                }
            }
            reply = conn.read_packet(&mut reply_buf) => {
                match reply {
                    Ok((n, _from)) => {
                        if let Some(endpoint) = reply_endpoint(&endpoints, token_addr) {
                            if let Err(e) = endpoint.send_reply(&reply_buf[..n], token_addr, client) {
                                debug!("ebpf {}: UDP reply to {client}: {e}", ctx.scope.label());
                            }
                        }
                    }
                    Err(e) => {
                        debug!("ebpf {}: UDP read from {dst_addr}: {e}", ctx.scope.label());
                        break;
                    }
                }
            }
            () = tokio::time::sleep(idle) => {
                debug!("ebpf {}: UDP flow {client} -> {destination} idle timeout", ctx.scope.label());
                break;
            }
        }
    }
    if let (Scope::Shared(backend), Some((key, value))) = (&ctx.scope, &shared_flow) {
        backend.delete_flow(key, value);
    }
    drop(flow_guard);
}

/// TCP DNS hijack: splice the connection to meow's DNS listener.
/// `dns_listen` presence is validated at start when hijack is on.
async fn relay_tcp_dns(stream: tokio::net::TcpStream, ctx: &ListenerCtx) {
    let Some(dns_listen) = ctx.dns_listen else {
        return;
    };
    let upstream = match connect_registered(dns_listen, ctx.local_backend.as_deref()) {
        Ok(stream) => stream,
        Err(e) => {
            warn!(
                "ebpf {}: connect DNS listener {dns_listen}: {e}",
                ctx.scope.label()
            );
            return;
        }
    };
    let mut client = stream;
    let mut upstream = upstream;
    if let Err(e) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
        debug!("ebpf {}: TCP DNS relay: {e}", ctx.scope.label());
    }
}

/// Connect a TCP socket to `addr`, registering its cookie with the
/// cgroup self-bypass map *before* connect so the hook cannot capture
/// the relay's own connection.
fn connect_registered(
    addr: SocketAddr,
    local_backend: Option<&CgroupBackend>,
) -> io::Result<tokio::net::TcpStream> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    if let Some(backend) = local_backend {
        backend.register_self_bypass(socket.as_fd());
    }
    socket.connect_timeout(&addr.into(), Duration::from_secs(5))?;
    socket.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(socket.into())
}

/// UDP DNS hijack: one query → meow's DNS listener → reply with the
/// token as source. Simplified upstream relay (no rate limiter; a
/// 5 s timeout bounds each spawned query).
async fn relay_udp_dns(
    query: Vec<u8>,
    client: SocketAddr,
    token_addr: IpAddr,
    endpoints: &[Arc<UdpEndpoint>],
    ctx: &ListenerCtx,
) {
    let Some(dns_listen) = ctx.dns_listen else {
        return;
    };
    let bind: SocketAddr = if dns_listen.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = match tokio::net::UdpSocket::bind(bind).await {
        Ok(socket) => socket,
        Err(e) => {
            warn!("ebpf {}: bind DNS relay socket: {e}", ctx.scope.label());
            return;
        }
    };
    if let Some(backend) = &ctx.local_backend {
        backend.register_self_bypass(socket.as_fd());
    }
    if let Err(e) = socket.connect(dns_listen).await {
        warn!(
            "ebpf {}: connect DNS listener {dns_listen}: {e}",
            ctx.scope.label()
        );
        return;
    }
    if let Err(e) = socket.send(&query).await {
        debug!("ebpf {}: send DNS query: {e}", ctx.scope.label());
        return;
    }
    let mut buf = vec![0u8; 65535];
    match tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buf)).await {
        Ok(Ok(n)) => {
            if let Some(endpoint) = reply_endpoint(endpoints, token_addr) {
                if let Err(e) = endpoint.send_reply(&buf[..n], token_addr, client) {
                    debug!("ebpf {}: DNS reply to {client}: {e}", ctx.scope.label());
                }
            }
        }
        Ok(Err(e)) => debug!("ebpf {}: DNS relay recv: {e}", ctx.scope.label()),
        Err(_) => debug!("ebpf {}: DNS relay timeout for {client}", ctx.scope.label()),
    }
}

fn boottime_ns() -> u64 {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: ts is a valid out-param.
    let ret = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    if ret != 0 {
        return 0;
    }
    (ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64
}

/// Shared flow janitor: sweep `shared_flow_by_original` for entries
/// idle past `max_idle` that no live userspace flow owns, deleting
/// both map halves. Simplified upstream janitor (fixed interval, no
/// pressure adaptation).
pub(crate) async fn shared_janitor(
    backend: Arc<SharedBackend>,
    active: ActiveFlows,
    listener_port: u16,
    max_idle: Duration,
) {
    let mut ticker = tokio::time::interval(Duration::from_secs(60));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let by_original = backend.flow_by_original_map();
        let by_token = backend.flow_by_token_map();
        let keys = match by_original.collect_keys(44, 8192) {
            Ok(keys) => keys,
            Err(e) => {
                debug!("ebpf shared janitor: scan flows: {e}");
                continue;
            }
        };
        let now = boottime_ns();
        let max_idle_ns = max_idle.as_nanos() as u64;
        let mut removed = 0usize;
        for key_bytes in keys {
            let Some(original_key) = SharedOriginalKey::from_bytes(&key_bytes) else {
                continue;
            };
            let Ok(Some(value_bytes)) = by_original.lookup(&key_bytes, 40) else {
                continue;
            };
            let Some(token_value) = SharedTokenValue::from_bytes(&value_bytes) else {
                continue;
            };
            if token_value.last_seen_ns == 0
                || now.saturating_sub(token_value.last_seen_ns) < max_idle_ns
            {
                continue;
            }
            // Rebuild the token-side key to check ownership + delete.
            let mut listener_key = SharedListenerKey {
                family: original_key.family,
                protocol: original_key.protocol,
                listener_port,
                token_addr: token_value.token_addr,
                client_port: original_key.client_port,
                client_addr: original_key.client_addr,
                ..SharedListenerKey::default()
            };
            listener_key.reserved = 0;
            let listener_key_bytes = listener_key.to_bytes();
            let owned = active
                .lock()
                .is_ok_and(|set| set.contains(&listener_key_bytes));
            if owned {
                continue;
            }
            let _ = by_original.delete(&key_bytes);
            let _ = by_token.delete(&listener_key_bytes);
            removed += 1;
        }
        if removed > 0 {
            debug!("ebpf shared janitor: swept {removed} idle flows");
        }
    }
}
