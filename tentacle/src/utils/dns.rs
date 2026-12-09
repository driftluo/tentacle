use std::{
    borrow::Cow,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
    vec::IntoIter,
};

use log::warn;

use crate::{
    multiaddr::{Multiaddr, Protocol},
    secio::PeerId,
    transports::parse_tls_domain_name,
    utils::{TransportType, extract_peer_id, find_type, socketaddr_to_multiaddr},
};

#[cfg(all(feature = "hickory-dns", not(feature = "system-dns")))]
mod backend {
    use std::{
        future::Future,
        io,
        net::{IpAddr, SocketAddr},
        pin::Pin,
        sync::{Mutex, OnceLock},
        vec::IntoIter,
    };

    use hickory_resolver::{TokioResolver, proto::rr::RData};

    use super::{DnsFamily, ResolveResult};

    pub(super) type LookupFuture = Pin<Box<dyn Future<Output = ResolveResult> + Send + 'static>>;

    pub(super) fn global_resolver() -> io::Result<TokioResolver> {
        static RESOLVER: OnceLock<Mutex<Option<TokioResolver>>> = OnceLock::new();
        let cell = RESOLVER.get_or_init(|| Mutex::new(None));
        let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(resolver) = guard.as_ref() {
            return Ok(resolver.clone());
        }
        let resolver = TokioResolver::builder_tokio()
            .map_err(|e| io::Error::other(format!("failed to load system DNS config: {e}")))?
            .build()
            .map_err(|e| io::Error::other(format!("failed to build hickory DNS resolver: {e}")))?;
        *guard = Some(resolver.clone());
        Ok(resolver)
    }

    pub(super) fn start_lookup(
        custom_resolver: Option<TokioResolver>,
        domain: String,
        port: u16,
        family: DnsFamily,
    ) -> LookupFuture {
        Box::pin(async move {
            if let Ok(ip) = domain.parse::<IpAddr>() {
                return match (family, ip) {
                    (DnsFamily::Ipv4, IpAddr::V4(_)) | (DnsFamily::Ipv6, IpAddr::V6(_)) => {
                        Ok(vec![SocketAddr::new(ip, port)].into_iter())
                    }
                    _ => Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("IP literal {ip} does not match {family:?}"),
                    )),
                };
            }

            let resolver = match custom_resolver {
                Some(r) => r,
                None => global_resolver()?,
            };

            let addrs: Vec<SocketAddr> = match family {
                DnsFamily::Ipv4 => {
                    let lookup = resolver
                        .ipv4_lookup(domain.as_str())
                        .await
                        .map_err(|e| io::Error::other(format!("dns ipv4 lookup failed: {e}")))?;
                    lookup
                        .answers()
                        .iter()
                        .filter_map(|record| match record.data {
                            RData::A(a) => Some(SocketAddr::new(IpAddr::V4(a.0), port)),
                            _ => None,
                        })
                        .collect()
                }
                DnsFamily::Ipv6 => {
                    let lookup = resolver
                        .ipv6_lookup(domain.as_str())
                        .await
                        .map_err(|e| io::Error::other(format!("dns ipv6 lookup failed: {e}")))?;
                    lookup
                        .answers()
                        .iter()
                        .filter_map(|record| match record.data {
                            RData::AAAA(aaaa) => Some(SocketAddr::new(IpAddr::V6(aaaa.0), port)),
                            _ => None,
                        })
                        .collect()
                }
            };

            let iter: IntoIter<SocketAddr> = addrs.into_iter();
            Ok(iter)
        })
    }
}

#[cfg(not(all(feature = "hickory-dns", not(feature = "system-dns"))))]
mod backend {
    use std::{
        future::Future,
        net::ToSocketAddrs,
        pin::Pin,
        sync::{Arc, OnceLock},
    };

    use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};

    use super::ResolveResult;

    /// Maximum number of concurrent OS blocking threads permitted for synchronous
    /// DNS resolution (`ToSocketAddrs::to_socket_addrs`).
    ///
    /// Tokio's default blocking pool cap is 512 threads; bounding DNS lookups well
    /// below that cap prevents stalling `getaddrinfo` calls from exhausting the
    /// shared blocking pool and starving unrelated blocking work.
    pub(crate) const MAX_CONCURRENT_DNS_LOOKUPS: usize = 32;

    pub(super) type LookupFn = Box<dyn FnOnce(String, u16) -> ResolveResult + Send + 'static>;
    pub(super) type AcquirePermitFuture =
        Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, AcquireError>> + Send + 'static>>;

    pub(super) fn global_dns_semaphore() -> Arc<Semaphore> {
        static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
        Arc::clone(SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_LOOKUPS))))
    }

    pub(super) fn spawn_lookup(
        permit: OwnedSemaphorePermit,
        domain: String,
        port: u16,
        lookup: Option<LookupFn>,
    ) -> crate::runtime::JoinHandle<ResolveResult> {
        crate::runtime::spawn_blocking(move || {
            // Keep the permit inside the blocking task until `to_socket_addrs`
            // actually exits, so a caller timing out cannot release the slot
            // early and let retries exceed `MAX_CONCURRENT_DNS_LOOKUPS`.
            let _permit = permit;
            match lookup {
                Some(f) => f(domain, port),
                None => (&domain[..], port).to_socket_addrs(),
            }
        })
    }
}

type ResolveResult = io::Result<IntoIter<SocketAddr>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DnsFamily {
    Ipv4,
    Ipv6,
}

fn dns_timeout_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "dns resolution timed out")
}

#[cfg(all(feature = "hickory-dns", not(feature = "system-dns")))]
enum ResolveState {
    Init,
    Resolving(backend::LookupFuture),
    Done,
}

#[cfg(not(all(feature = "hickory-dns", not(feature = "system-dns"))))]
enum ResolveState {
    Init,
    AcquiringPermit(backend::AcquirePermitFuture),
    Resolving(crate::runtime::JoinHandle<ResolveResult>),
    Done,
}

/// DNS resolver, use on multi-thread tokio runtime
pub struct DnsResolver {
    source_address: Multiaddr,
    ty: TransportType,
    peer_id: Option<PeerId>,
    port: u16,
    domain: String,
    #[cfg_attr(
        not(all(feature = "hickory-dns", not(feature = "system-dns"))),
        allow(dead_code)
    )]
    family: DnsFamily,
    timeout: Option<Duration>,
    delay: Option<Pin<Box<crate::runtime::Delay>>>,
    #[cfg(all(feature = "hickory-dns", not(feature = "system-dns")))]
    custom_resolver: Option<hickory_resolver::TokioResolver>,
    #[cfg(not(all(feature = "hickory-dns", not(feature = "system-dns"))))]
    semaphore: std::sync::Arc<tokio::sync::Semaphore>,
    #[cfg(not(all(feature = "hickory-dns", not(feature = "system-dns"))))]
    lookup_fn: Option<backend::LookupFn>,
    state: ResolveState,
}

impl DnsResolver {
    /// If address like `/dns4/localhost/tcp/80` or `"/dns6/localhost/tcp/80"`,
    /// it will be return Some, else None
    pub fn new(source_address: Multiaddr) -> Option<Self> {
        let mut iter = source_address.iter().peekable();

        let (domain, port, family) = loop {
            if iter.peek().is_none() {
                break (None, None, None);
            }
            match iter.peek() {
                Some(Protocol::Dns4(_)) | Some(Protocol::Dns6(_)) => (),
                _ => {
                    // this ignore is true
                    let _ignore = iter.next();
                    continue;
                }
            }

            let proto1 = iter.next()?;
            let proto2 = iter.next()?;

            match (proto1, proto2) {
                (Protocol::Dns4(domain), Protocol::Tcp(port)) => {
                    break (Some(domain), Some(port), Some(DnsFamily::Ipv4));
                }
                (Protocol::Dns6(domain), Protocol::Tcp(port)) => {
                    break (Some(domain), Some(port), Some(DnsFamily::Ipv6));
                }
                _ => (),
            }
        };

        match (domain, port, family) {
            (Some(domain), Some(port), Some(family)) => Some(DnsResolver {
                ty: find_type(&source_address),
                peer_id: extract_peer_id(&source_address),
                domain: domain.to_string(),
                source_address,
                port,
                family,
                timeout: None,
                delay: None,
                #[cfg(all(feature = "hickory-dns", not(feature = "system-dns")))]
                custom_resolver: None,
                #[cfg(not(all(feature = "hickory-dns", not(feature = "system-dns"))))]
                semaphore: backend::global_dns_semaphore(),
                #[cfg(not(all(feature = "hickory-dns", not(feature = "system-dns"))))]
                lookup_fn: None,
                state: ResolveState::Init,
            }),
            _ => None,
        }
    }

    /// Enforce an upper bound on how long DNS resolution may take before
    /// returning `io::ErrorKind::TimedOut`.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    #[cfg(all(test, feature = "hickory-dns", not(feature = "system-dns")))]
    fn with_hickory_resolver(mut self, resolver: hickory_resolver::TokioResolver) -> Self {
        self.custom_resolver = Some(resolver);
        self
    }

    #[cfg(all(test, not(all(feature = "hickory-dns", not(feature = "system-dns")))))]
    fn with_semaphore_and_lookup<F>(
        mut self,
        semaphore: std::sync::Arc<tokio::sync::Semaphore>,
        lookup: F,
    ) -> Self
    where
        F: FnOnce(String, u16) -> ResolveResult + Send + 'static,
    {
        self.semaphore = semaphore;
        self.lookup_fn = Some(Box::new(lookup));
        self
    }

    fn poll_timeout_expired(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(timeout) = self.timeout else {
            return false;
        };
        if timeout.is_zero() {
            return true;
        }
        let delay = self
            .delay
            .get_or_insert_with(|| Box::pin(crate::runtime::delay_for(timeout)));
        delay.as_mut().poll(cx).is_ready()
    }

    fn new_addr(
        &mut self,
        mut iter: IntoIter<SocketAddr>,
    ) -> Poll<Result<Multiaddr, (Multiaddr, io::Error)>> {
        match iter.next() {
            Some(address) => {
                let mut address = socketaddr_to_multiaddr(address);
                match self.ty {
                    TransportType::Tcp | TransportType::Memory => (),
                    TransportType::Tls => {
                        let domain_name = parse_tls_domain_name(&self.source_address)
                            .map(Cow::Owned)
                            .unwrap_or(Cow::Borrowed(""));

                        address.push(Protocol::Tls(domain_name));
                    }
                    TransportType::Ws => address.push(Protocol::Ws),
                    TransportType::Wss => address.push(Protocol::Wss),
                    TransportType::Onion => {
                        warn!("Onion transport type should not have dns resolve")
                    }
                    TransportType::QuicV1 => {
                        warn!("QUIC dns resolve is not supported in v1");
                    }
                }

                if let Some(peer_id) = self.peer_id.take() {
                    address.push(Protocol::P2P(Cow::Owned(peer_id.into_bytes())))
                }
                Poll::Ready(Ok(address))
            }
            None => Poll::Ready(Err((
                self.source_address.clone(),
                io::ErrorKind::InvalidData.into(),
            ))),
        }
    }
}

#[cfg(all(feature = "hickory-dns", not(feature = "system-dns")))]
impl Future for DnsResolver {
    type Output = Result<Multiaddr, (Multiaddr, io::Error)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            match &mut self.state {
                ResolveState::Done => {
                    return Poll::Ready(Err((
                        self.source_address.clone(),
                        io::Error::other("dns resolver polled after completion"),
                    )));
                }
                ResolveState::Init => {
                    if self.poll_timeout_expired(cx) {
                        self.state = ResolveState::Done;
                        return Poll::Ready(Err((
                            self.source_address.clone(),
                            dns_timeout_error(),
                        )));
                    }

                    let fut = backend::start_lookup(
                        self.custom_resolver.take(),
                        self.domain.clone(),
                        self.port,
                        self.family,
                    );
                    self.state = ResolveState::Resolving(fut);
                }
                ResolveState::Resolving(fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        if self.poll_timeout_expired(cx) {
                            // Dropping `fut` cancels the async DNS query and closes
                            // its UDP socket immediately without leaking any thread.
                            self.state = ResolveState::Done;
                            return Poll::Ready(Err((
                                self.source_address.clone(),
                                dns_timeout_error(),
                            )));
                        }
                        return Poll::Pending;
                    }
                    Poll::Ready(res) => {
                        self.state = ResolveState::Done;
                        return match res {
                            Ok(iter) => self.new_addr(iter),
                            Err(e) => Poll::Ready(Err((self.source_address.clone(), e))),
                        };
                    }
                },
            }
        }
    }
}

#[cfg(not(all(feature = "hickory-dns", not(feature = "system-dns"))))]
impl Future for DnsResolver {
    type Output = Result<Multiaddr, (Multiaddr, io::Error)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        use futures::FutureExt;
        use std::sync::Arc;
        use tokio::sync::TryAcquireError;

        #[cfg(feature = "tokio-runtime")]
        loop {
            match &mut self.state {
                ResolveState::Done => {
                    return Poll::Ready(Err((
                        self.source_address.clone(),
                        io::Error::other("dns resolver polled after completion"),
                    )));
                }
                ResolveState::Init => {
                    if self.poll_timeout_expired(cx) {
                        self.state = ResolveState::Done;
                        return Poll::Ready(Err((
                            self.source_address.clone(),
                            dns_timeout_error(),
                        )));
                    }

                    match self.semaphore.clone().try_acquire_owned() {
                        Ok(permit) => {
                            let handle = backend::spawn_lookup(
                                permit,
                                self.domain.clone(),
                                self.port,
                                self.lookup_fn.take(),
                            );
                            self.state = ResolveState::Resolving(handle);
                        }
                        Err(TryAcquireError::NoPermits) => {
                            let sem = Arc::clone(&self.semaphore);
                            self.state = ResolveState::AcquiringPermit(Box::pin(async move {
                                sem.acquire_owned().await
                            }));
                        }
                        Err(TryAcquireError::Closed) => {
                            self.state = ResolveState::Done;
                            return Poll::Ready(Err((
                                self.source_address.clone(),
                                io::Error::other("dns resolver semaphore closed"),
                            )));
                        }
                    }
                }
                ResolveState::AcquiringPermit(fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        if self.poll_timeout_expired(cx) {
                            self.state = ResolveState::Done;
                            return Poll::Ready(Err((
                                self.source_address.clone(),
                                dns_timeout_error(),
                            )));
                        }
                        return Poll::Pending;
                    }
                    Poll::Ready(Ok(permit)) => {
                        if self.poll_timeout_expired(cx) {
                            drop(permit);
                            self.state = ResolveState::Done;
                            return Poll::Ready(Err((
                                self.source_address.clone(),
                                dns_timeout_error(),
                            )));
                        }
                        let handle = backend::spawn_lookup(
                            permit,
                            self.domain.clone(),
                            self.port,
                            self.lookup_fn.take(),
                        );
                        self.state = ResolveState::Resolving(handle);
                    }
                    Poll::Ready(Err(_)) => {
                        self.state = ResolveState::Done;
                        return Poll::Ready(Err((
                            self.source_address.clone(),
                            io::Error::other("dns resolver semaphore closed"),
                        )));
                    }
                },
                ResolveState::Resolving(handle) => match handle.poll_unpin(cx) {
                    Poll::Pending => {
                        if self.poll_timeout_expired(cx) {
                            self.state = ResolveState::Done;
                            return Poll::Ready(Err((
                                self.source_address.clone(),
                                dns_timeout_error(),
                            )));
                        }
                        return Poll::Pending;
                    }
                    Poll::Ready(res) => {
                        self.state = ResolveState::Done;
                        return match res {
                            Ok(Ok(iter)) => self.new_addr(iter),
                            Err(e) => Poll::Ready(Err((self.source_address.clone(), e.into()))),
                            Ok(Err(e)) => Poll::Ready(Err((self.source_address.clone(), e))),
                        };
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod test {
    use std::{
        io,
        time::{Duration, Instant},
    };

    use crate::{
        multiaddr::{Multiaddr, Protocol},
        utils::dns::DnsResolver,
    };

    #[test]
    fn dns_parser() {
        let future: DnsResolver =
            DnsResolver::new("/dns4/localhost/tcp/80".parse().unwrap()).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let addr = rt.block_on(future).unwrap();
        match addr.iter().next().unwrap() {
            Protocol::Ip4(_) => {
                assert_eq!("/ip4/127.0.0.1/tcp/80".parse::<Multiaddr>().unwrap(), addr)
            }
            Protocol::Ip6(_) => assert_eq!("/ip6/::1/tcp/80".parse::<Multiaddr>().unwrap(), addr),
            _ => panic!("Dns resolver fail"),
        }
    }

    #[cfg(all(feature = "hickory-dns", not(feature = "system-dns")))]
    mod hickory_tests {
        use super::*;
        use hickory_resolver::{
            TokioResolver,
            config::{ConnectionConfig, NameServerConfig, ResolverConfig},
            net::runtime::TokioRuntimeProvider,
            proto::{
                op::{Message, OpCode, ResponseCode},
                rr::{RData, Record, RecordType, rdata},
            },
        };
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
        use tokio::net::UdpSocket;

        fn build_test_resolver(server_addr: SocketAddr) -> TokioResolver {
            let mut conn = ConnectionConfig::udp();
            conn.port = server_addr.port();
            let ns = NameServerConfig::new(server_addr.ip(), true, vec![conn]);
            let config = ResolverConfig::from_parts(None, vec![], vec![ns]);
            let mut builder =
                TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
            builder.options_mut().timeout = Duration::from_secs(10);
            builder.options_mut().attempts = 2;
            builder.build().expect("build test hickory resolver")
        }

        #[test]
        fn dns_zero_timeout_fails_immediately() {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let resolver = build_test_resolver(server.local_addr().unwrap());

                let addr: Multiaddr = "/dns4/zero-timeout.invalid/tcp/80".parse().unwrap();
                let err = DnsResolver::new(addr.clone())
                    .unwrap()
                    .with_timeout(Duration::ZERO)
                    .with_hickory_resolver(resolver)
                    .await
                    .expect_err("zero timeout must fail immediately");

                assert_eq!(err.0, addr);
                assert_eq!(err.1.kind(), io::ErrorKind::TimedOut);
            });
        }

        #[test]
        fn hickory_stalling_dns_times_out_and_does_not_starve_fast_dns() {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let server_addr = server.local_addr().unwrap();

                // Mock DNS server: replies immediately for `fast.test.`, drops all `stall-*.test.`.
                let srv_task = crate::runtime::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok((len, peer)) = server.recv_from(&mut buf).await {
                        let Ok(req) = Message::from_vec(&buf[..len]) else {
                            continue;
                        };
                        let Some(query) = req.queries.first() else {
                            continue;
                        };
                        let name = query.name().to_string();
                        if name.starts_with("fast.") {
                            let mut resp = Message::response(req.metadata.id, OpCode::Query);
                            resp.metadata.recursion_desired = req.metadata.recursion_desired;
                            resp.metadata.recursion_available = true;
                            resp.metadata.response_code = ResponseCode::NoError;
                            resp.add_query(query.clone());
                            match query.query_type() {
                                RecordType::A => {
                                    resp.add_answer(Record::from_rdata(
                                        query.name().clone(),
                                        60,
                                        RData::A(rdata::A(Ipv4Addr::new(127, 0, 0, 42))),
                                    ));
                                }
                                RecordType::AAAA => {
                                    resp.add_answer(Record::from_rdata(
                                        query.name().clone(),
                                        60,
                                        RData::AAAA(rdata::AAAA(Ipv6Addr::LOCALHOST)),
                                    ));
                                }
                                _ => {}
                            }
                            if let Ok(wire) = resp.to_vec() {
                                let _ = server.send_to(&wire, peer).await;
                            }
                        }
                    }
                });

                let resolver = build_test_resolver(server_addr);

                // Launch 24 stalling queries (timeout 120ms, resolver internal timeout 10s).
                let t0 = Instant::now();
                let mut stall_tasks = Vec::new();
                for i in 0..24 {
                    let addr: Multiaddr = format!("/dns4/stall-{i}.test/tcp/8115").parse().unwrap();
                    let fut = DnsResolver::new(addr)
                        .unwrap()
                        .with_timeout(Duration::from_millis(120))
                        .with_hickory_resolver(resolver.clone());
                    stall_tasks.push(crate::runtime::spawn(fut));
                }

                // While stalling queries are active, a fast query resolves immediately.
                let fast_v4: Multiaddr = "/dns4/fast.test/tcp/8115".parse().unwrap();
                let t_fast = Instant::now();
                let resolved_v4 = DnsResolver::new(fast_v4)
                    .unwrap()
                    .with_timeout(Duration::from_secs(1))
                    .with_hickory_resolver(resolver.clone())
                    .await
                    .expect("fast /dns4/ query should succeed alongside stalling queries");
                assert_eq!(
                    resolved_v4,
                    "/ip4/127.0.0.42/tcp/8115".parse::<Multiaddr>().unwrap()
                );
                assert!(t_fast.elapsed() < Duration::from_millis(200));

                // Verify /dns6/ resolves strictly to IPv6.
                let fast_v6: Multiaddr = "/dns6/fast.test/tcp/8115".parse().unwrap();
                let resolved_v6 = DnsResolver::new(fast_v6)
                    .unwrap()
                    .with_timeout(Duration::from_secs(1))
                    .with_hickory_resolver(resolver.clone())
                    .await
                    .expect("fast /dns6/ query should resolve IPv6");
                assert_eq!(
                    resolved_v6,
                    "/ip6/::1/tcp/8115".parse::<Multiaddr>().unwrap()
                );

                // Every stalling query must time out promptly at ~120ms (not 10s).
                for task in stall_tasks {
                    let err = task
                        .await
                        .expect("join")
                        .expect_err("stalling query must time out");
                    assert_eq!(err.1.kind(), io::ErrorKind::TimedOut);
                }
                assert!(t0.elapsed() < Duration::from_secs(1));

                // Verify literal IP shortcut matches family.
                let lit_v4: Multiaddr = "/dns4/127.0.0.1/tcp/80".parse().unwrap();
                let resolved_lit = DnsResolver::new(lit_v4)
                    .unwrap()
                    .with_timeout(Duration::from_secs(1))
                    .with_hickory_resolver(resolver)
                    .await
                    .unwrap();
                assert_eq!(
                    resolved_lit,
                    "/ip4/127.0.0.1/tcp/80".parse::<Multiaddr>().unwrap()
                );

                srv_task.abort();
            });
        }
    }

    #[cfg(not(all(feature = "hickory-dns", not(feature = "system-dns"))))]
    mod system_dns_tests {
        use super::*;
        use std::{
            net::{IpAddr, Ipv4Addr, SocketAddr},
            sync::{
                Arc, Condvar, Mutex,
                atomic::{AtomicUsize, Ordering},
            },
        };
        use tokio::sync::Semaphore;

        struct BlockingGate {
            released: Mutex<bool>,
            cv: Condvar,
        }

        impl BlockingGate {
            fn new() -> Arc<Self> {
                Arc::new(Self {
                    released: Mutex::new(false),
                    cv: Condvar::new(),
                })
            }

            fn wait(&self) {
                let mut guard = self.released.lock().unwrap();
                while !*guard {
                    guard = self.cv.wait(guard).unwrap();
                }
            }

            fn release(&self) {
                let mut guard = self.released.lock().unwrap();
                *guard = true;
                self.cv.notify_all();
            }
        }

        #[test]
        fn dns_zero_timeout_fails_immediately_without_spawning() {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let sem = Arc::new(Semaphore::new(1));
                let invoked = Arc::new(AtomicUsize::new(0));
                let invoked_clone = Arc::clone(&invoked);

                let addr: Multiaddr = "/dns4/zero-timeout.invalid/tcp/80".parse().unwrap();
                let resolver =
                    DnsResolver::new(addr.clone())
                        .unwrap()
                        .with_timeout(Duration::ZERO)
                        .with_semaphore_and_lookup(Arc::clone(&sem), move |_, port| {
                            invoked_clone.fetch_add(1, Ordering::SeqCst);
                            Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)]
                                .into_iter())
                        });

                let err = resolver.await.expect_err("zero timeout must fail");
                assert_eq!(err.0, addr);
                assert_eq!(err.1.kind(), io::ErrorKind::TimedOut);
                assert_eq!(invoked.load(Ordering::SeqCst), 0);
                assert_eq!(sem.available_permits(), 1);
            });
        }

        #[test]
        fn dns_timeout_aborts_stalling_lookup_and_holds_permit_until_blocking_exits() {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let sem = Arc::new(Semaphore::new(1));
                let gate = BlockingGate::new();
                let gate_clone = Arc::clone(&gate);
                let started = Arc::new(AtomicUsize::new(0));
                let started_clone = Arc::clone(&started);

                let addr: Multiaddr = "/dns4/stall.invalid/tcp/80".parse().unwrap();
                let resolver =
                    DnsResolver::new(addr.clone())
                        .unwrap()
                        .with_timeout(Duration::from_millis(80))
                        .with_semaphore_and_lookup(Arc::clone(&sem), move |_, port| {
                            started_clone.fetch_add(1, Ordering::SeqCst);
                            gate_clone.wait();
                            Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)]
                                .into_iter())
                        });

                let t0 = Instant::now();
                let err = resolver.await.expect_err("stalling lookup must time out");
                let elapsed = t0.elapsed();

                assert_eq!(err.0, addr);
                assert_eq!(err.1.kind(), io::ErrorKind::TimedOut);
                assert!(elapsed >= Duration::from_millis(70));
                assert!(elapsed < Duration::from_millis(500));
                assert_eq!(started.load(Ordering::SeqCst), 1);

                // Permit must remain pinned while the OS blocking thread is still running.
                assert_eq!(sem.available_permits(), 0);

                // Once the blocking call finishes, the permit is returned to the pool.
                gate.release();
                for _ in 0..50 {
                    if sem.available_permits() == 1 {
                        break;
                    }
                    crate::runtime::delay_for(Duration::from_millis(10)).await;
                }
                assert_eq!(sem.available_permits(), 1);
            });
        }

        #[test]
        fn dns_concurrency_cap_prevents_blocking_pool_exhaustion() {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                const CAP: usize = 2;
                const TOTAL: usize = 8;

                let sem = Arc::new(Semaphore::new(CAP));
                let gate = BlockingGate::new();
                let active = Arc::new(AtomicUsize::new(0));
                let max_active = Arc::new(AtomicUsize::new(0));
                let total_invoked = Arc::new(AtomicUsize::new(0));

                let mut tasks = Vec::with_capacity(TOTAL);
                for i in 0..TOTAL {
                    let sem_c = Arc::clone(&sem);
                    let gate_c = Arc::clone(&gate);
                    let active_c = Arc::clone(&active);
                    let max_active_c = Arc::clone(&max_active);
                    let total_c = Arc::clone(&total_invoked);
                    let addr: Multiaddr = format!("/dns4/cap-{i}.invalid/tcp/80").parse().unwrap();

                    let resolver = DnsResolver::new(addr)
                        .unwrap()
                        .with_timeout(Duration::from_millis(120))
                        .with_semaphore_and_lookup(sem_c, move |_, port| {
                            total_c.fetch_add(1, Ordering::SeqCst);
                            let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
                            max_active_c.fetch_max(cur, Ordering::SeqCst);
                            gate_c.wait();
                            active_c.fetch_sub(1, Ordering::SeqCst);
                            Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)]
                                .into_iter())
                        });

                    tasks.push(crate::runtime::spawn(resolver));
                }

                // Wait for all 8 callers to time out while the 2 blocking threads stay pinned.
                for task in tasks {
                    let res = task.await.expect("task join");
                    let err = res.expect_err("all stalled lookups must time out");
                    assert_eq!(err.1.kind(), io::ErrorKind::TimedOut);
                }

                // Strictly no more than `CAP` blocking lookups may ever have been spawned.
                assert_eq!(max_active.load(Ordering::SeqCst), CAP);
                assert_eq!(total_invoked.load(Ordering::SeqCst), CAP);
                assert_eq!(sem.available_permits(), 0);

                // Release the pinned blocking lookups and verify subsequent resolution succeeds.
                gate.release();
                for _ in 0..50 {
                    if sem.available_permits() == CAP {
                        break;
                    }
                    crate::runtime::delay_for(Duration::from_millis(10)).await;
                }
                assert_eq!(sem.available_permits(), CAP);

                let ok_addr: Multiaddr = "/dns4/recovered.local/tcp/8115".parse().unwrap();
                let resolved =
                    DnsResolver::new(ok_addr)
                        .unwrap()
                        .with_timeout(Duration::from_secs(1))
                        .with_semaphore_and_lookup(Arc::clone(&sem), |_, port| {
                            Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)]
                                .into_iter())
                        })
                        .await
                        .expect("resolution should recover once permits are freed");
                assert_eq!(
                    resolved,
                    "/ip4/127.0.0.1/tcp/8115".parse::<Multiaddr>().unwrap()
                );
            });
        }
    }
}
