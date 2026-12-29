use futures::{SinkExt, channel::mpsc, future::poll_fn, prelude::*, stream::StreamExt};
use log::{debug, error, trace};
use nohash_hasher::IntMap;
use secio::KeyProvider;
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use tokio::io::{AsyncRead, AsyncWrite};

#[cfg(not(target_family = "wasm"))]
use crate::service::helper::Listener;
use crate::{
    ProtocolId, SessionId,
    buffer::Buffer,
    channel::{mpsc as priority_mpsc, mpsc::Priority},
    context::{ServiceContext, SessionContext, SessionController},
    error::{DialerErrorKind, ListenErrorKind, ProtocolHandleErrorKind, TransportErrorKind},
    multiaddr::{Multiaddr, Protocol},
    protocol_handle_stream::{
        ServiceProtocolEvent, ServiceProtocolStream, SessionProtocolEvent, SessionProtocolStream,
    },
    secio::PublicKey,
    service::{
        config::{ServiceConfig, State},
        event::{ServiceEventAndError, ServiceTask},
        future_task::{BoxedFutureTask, FutureTaskManager},
        helper::{HandshakeContext, Source},
    },
    session::{Session, SessionEvent, SessionMeta},
    traits::ServiceHandle,
    transports::{MultiIncoming, MultiTransport, TransportDial, TransportListen},
    utils::extract_peer_id,
};

#[cfg(feature = "quic")]
use crate::{
    quic::{
        endpoint::{QuicEndpoint, QuicEndpointHandle},
        session::QuicSession,
    },
    session::QuicListenAccepted,
    utils::{TransportType, find_type},
};

pub(crate) mod config;
mod control;
pub(crate) mod event;
pub(crate) mod future_task;
mod helper;

pub use crate::service::{
    config::{
        HandshakeType, ProtocolHandle, ProtocolMeta, SocketState, TargetProtocol, TargetSession,
        TcpSocket, TransformerContext,
    },
    control::{ServiceAsyncControl, ServiceControl},
    event::{RawSessionInfo, ServiceError, ServiceEvent},
    helper::SessionType,
};
use bytes::Bytes;

#[cfg(feature = "tls")]
pub use crate::service::config::TlsConfig;

type Result<T> = std::result::Result<T, TransportErrorKind>;

/// Output of the transport-agnostic session-registration steps. The caller
/// uses these fields to build a per-multiplexer session loop (`Session` for
/// yamux, `QuicSession` for QUIC).
struct SessionOpenContext {
    target: TargetProtocol,
    meta: SessionMeta,
    service_event_receiver: priority_mpsc::Receiver<SessionEvent>,
}

/// Outcome of resolving `(HandshakeType, quic_config)` at service
/// construction time. Each variant is dispatched to a different user-
/// visible error by [`InnerService::resolve_quic_endpoint`], so the
/// caller can distinguish "user didn't enable QUIC" from "user enabled
/// it incorrectly" from "user enabled it correctly but build failed".
#[cfg(feature = "quic")]
enum QuicEndpointSlot {
    /// `(HandshakeType::Noop, None)` — neither secio nor QUIC was
    /// requested. Dial / listen of `/quic-v1` surfaces as
    /// [`TransportErrorKind::NotSupported`].
    NotRequested,
    /// `(HandshakeType::Secio, None)` — service has a secio identity
    /// but `ServiceBuilder::quic_config(...)` was not called. Surfaces
    /// as [`QuicErrorKind::NotConfigured`] so the user gets an
    /// actionable hint instead of the generic `NotSupported`.
    NotConfigured,
    /// `(HandshakeType::Noop, Some)` — user enabled QUIC but the
    /// service has no secio identity to bind into the TLS cert, or
    /// `QuicEndpoint::new` failed at build time. Surfaces as
    /// [`QuicErrorKind::Misconfigured`].
    Misconfigured(String),
    /// `(HandshakeType::Secio, Some)` and `QuicEndpoint::new` succeeded.
    Ready(Arc<dyn QuicEndpointHandle>),
}

struct InnerService<K> {
    protocol_configs: IntMap<ProtocolId, ProtocolMeta>,

    sessions: IntMap<SessionId, SessionController>,

    multi_transport: MultiTransport,

    /// Five-state QUIC endpoint slot capturing every distinct outcome of
    /// `(HandshakeType, quic_config)` so each can be reported with a
    /// precise error instead of collapsing into `NotSupported`.
    /// See [`QuicEndpointSlot`] for the per-state user-visible error.
    #[cfg(feature = "quic")]
    quic_endpoint: QuicEndpointSlot,

    handshake_type: HandshakeType<K>,

    listens: HashSet<Multiaddr>,

    #[cfg(all(not(target_family = "wasm"), feature = "upnp"))]
    igd_client: Option<crate::upnp::IgdClient>,

    dial_protocols: HashMap<Multiaddr, TargetProtocol>,
    config: ServiceConfig,
    /// service state
    state: State,

    next_session: SessionId,

    before_sends: IntMap<ProtocolId, Box<dyn Fn(bytes::Bytes) -> bytes::Bytes + Send + 'static>>,

    handle_sender: mpsc::Sender<ServiceEventAndError>,

    future_task_sender: mpsc::Sender<BoxedFutureTask>,

    service_proto_handles: IntMap<ProtocolId, mpsc::Sender<ServiceProtocolEvent>>,

    session_proto_handles: HashMap<(SessionId, ProtocolId), mpsc::Sender<SessionProtocolEvent>>,

    /// Send events to service, clone to session
    session_event_sender: mpsc::Sender<SessionEvent>,
    /// Receive event from service
    session_event_receiver: mpsc::Receiver<SessionEvent>,

    /// External event is passed in from this
    service_context: ServiceContext,
    /// External event receiver
    service_task_receiver: priority_mpsc::Receiver<ServiceTask>,

    shutdown: Arc<AtomicBool>,

    wait_handle: Vec<(
        Option<futures::channel::oneshot::Sender<()>>,
        crate::runtime::JoinHandle<()>,
    )>,
}

/// An abstraction of p2p service, currently only supports TCP/websocket protocol
pub struct Service<T, K> {
    /// Can be upgrade to list service level protocols
    handle: T,
    service_context: ServiceContext,
    recv: mpsc::Receiver<ServiceEventAndError>,

    // Future task manager
    future_task_manager: Option<FutureTaskManager>,

    inner_service: Option<InnerService<K>>,
}

impl<T, K> Service<T, K>
where
    T: ServiceHandle + Unpin,
    K: KeyProvider,
{
    /// New a Service
    pub(crate) fn new(
        protocol_configs: IntMap<ProtocolId, ProtocolMeta>,
        handle: T,
        handshake_type: HandshakeType<K>,
        forever: bool,
        config: ServiceConfig,
    ) -> Self {
        let (session_event_sender, session_event_receiver) =
            mpsc::channel(config.session_config.channel_size);
        let (task_sender, task_receiver) =
            priority_mpsc::channel(config.session_config.channel_size);
        let (future_task_sender, future_task_receiver) =
            mpsc::channel(config.session_config.channel_size);
        let (user_handle_sender, user_handle_receiver) =
            mpsc::channel(config.session_config.channel_size);
        let shutdown = Arc::new(AtomicBool::new(false));
        #[cfg(all(not(target_family = "wasm"), feature = "upnp"))]
        let igd_client = if config.upnp {
            crate::upnp::IgdClient::new()
        } else {
            None
        };

        let service_context = ServiceContext::new(task_sender, shutdown.clone());

        // QUIC endpoint is built up-front (binding nothing) so that listen /
        // dial calls can clone it. Each `(HandshakeType, quic_config)`
        // combination is recorded as a distinct `QuicEndpointSlot` so
        // subsequent listen / dial calls can report a precise error
        // instead of collapsing into `NotSupported`.
        #[cfg(feature = "quic")]
        let quic_endpoint: QuicEndpointSlot = match (&handshake_type, config.quic_config.as_ref()) {
            (HandshakeType::Secio(key), Some(cfg)) => {
                match QuicEndpoint::new(key.clone(), cfg.clone()) {
                    Ok(ep) => QuicEndpointSlot::Ready(Arc::new(ep) as Arc<dyn QuicEndpointHandle>),
                    Err(e) => {
                        let msg = format!("failed to build quic endpoint: {:?}", e);
                        log::error!("{}", msg);
                        QuicEndpointSlot::Misconfigured(msg)
                    }
                }
            }
            (HandshakeType::Noop, Some(_)) => {
                let msg = "ServiceBuilder::quic_config(...) was set but \
                           HandshakeType::Noop has no secio identity to bind \
                           into the QUIC TLS certificate"
                    .to_string();
                log::error!("{}", msg);
                QuicEndpointSlot::Misconfigured(msg)
            }
            (HandshakeType::Secio(_), None) => QuicEndpointSlot::NotConfigured,
            (HandshakeType::Noop, None) => QuicEndpointSlot::NotRequested,
        };

        Service {
            handle,
            service_context: service_context.clone_self(),
            recv: user_handle_receiver,

            future_task_manager: Some(FutureTaskManager::new(
                future_task_receiver,
                shutdown.clone(),
            )),

            inner_service: Some(InnerService {
                protocol_configs,
                before_sends: HashMap::default(),
                handle_sender: user_handle_sender,
                future_task_sender,
                handshake_type,
                #[cfg(feature = "quic")]
                quic_endpoint,
                multi_transport: {
                    #[cfg(target_family = "wasm")]
                    let transport = MultiTransport::new(config.timeout.timeout);
                    #[allow(clippy::let_and_return)]
                    #[cfg(not(target_family = "wasm"))]
                    let transport = MultiTransport::new(
                        config.timeout,
                        config.tcp_config.clone(),
                        config.trusted_proxies.clone(),
                    );
                    #[cfg(feature = "tls")]
                    let transport = transport.tls_config(config.tls_config.clone());
                    transport
                },
                sessions: HashMap::default(),
                service_proto_handles: HashMap::default(),
                session_proto_handles: HashMap::default(),
                listens: HashSet::new(),
                #[cfg(all(not(target_family = "wasm"), feature = "upnp"))]
                igd_client,
                dial_protocols: HashMap::default(),
                state: State::new(forever),
                next_session: SessionId::default(),
                session_event_sender,
                session_event_receiver,
                service_context,
                config,
                service_task_receiver: task_receiver,
                shutdown,
                wait_handle: Vec::new(),
            }),
        }
    }

    /// Listen on the given address.
    ///
    /// Return really listen multiaddr, but if use `/dns4/localhost/tcp/80`,
    /// it will return original value, and create a future task to DNS resolver later.
    pub async fn listen(&mut self, address: Multiaddr) -> Result<Multiaddr> {
        let inner = self.inner_service.as_mut().unwrap();

        #[cfg(feature = "quic")]
        if matches!(find_type(&address), TransportType::QuicV1) {
            return inner.listen_quic(address).await;
        }

        let listen_future = inner.multi_transport.clone().listen(address.clone())?;

        #[cfg(target_family = "wasm")]
        unreachable!();

        #[cfg(not(target_family = "wasm"))]
        match listen_future.await {
            Ok((addr, incoming)) => {
                let listen_address = addr.clone();

                let _ignore = inner
                    .handle_sender
                    .send(
                        ServiceEvent::ListenStarted {
                            address: listen_address.clone(),
                        }
                        .into(),
                    )
                    .await;
                #[cfg(feature = "upnp")]
                if let Some(client) = inner.igd_client.as_mut() {
                    client.register(&listen_address)
                }
                let clear_addr = listen_address
                    .into_iter()
                    .map(|p| {
                        if let Protocol::Tls(_) = p {
                            Protocol::Tls(Default::default())
                        } else {
                            p
                        }
                    })
                    .collect::<Multiaddr>();
                inner.listens.insert(clear_addr);

                if !matches!(incoming, MultiIncoming::TcpUpgrade) {
                    inner.spawn_listener(incoming, listen_address);
                }

                Ok(addr)
            }
            Err(err) => Err(err),
        }
    }

    /// Dial the given address, doesn't actually make a request, just generate a future
    pub async fn dial(&mut self, address: Multiaddr, target: TargetProtocol) -> Result<&mut Self> {
        let inner = self.inner_service.as_mut().unwrap();

        // Skip if the exact address or any other address with the same
        // /p2p/<peer_id> is already being dialed. Mirrors the check in
        // `handle_service_task`'s `ServiceTask::Dial` arm so both entry
        // points behave identically across transports.
        if inner.dial_protocols.contains_key(&address)
            || extract_peer_id(&address)
                .map(|peer_id| {
                    inner.dial_protocols.keys().any(|addr| {
                        if let Some(addr_peer_id) = extract_peer_id(addr) {
                            addr_peer_id == peer_id
                        } else {
                            false
                        }
                    })
                })
                .unwrap_or_default()
        {
            return Ok(self);
        }

        #[cfg(feature = "quic")]
        if matches!(find_type(&address), TransportType::QuicV1) {
            inner.dial_inner_quic(address, target)?;
            return Ok(self);
        }

        let dial_future = inner.multi_transport.clone().dial(address.clone())?;

        match dial_future.await {
            Ok((addr, incoming)) => {
                inner.handshake(incoming, SessionType::Outbound, addr, None);
                inner.dial_protocols.insert(address, target);
                inner.state.increase();
                Ok(self)
            }
            Err(err) => Err(err),
        }
    }

    /// Get service control, control can send tasks externally to the runtime inside
    pub fn control(&self) -> &ServiceAsyncControl {
        self.service_context.control()
    }

    /// start service
    pub async fn run(&mut self) {
        let mut inner = self.inner_service.take().unwrap();
        if let Some(stream) = self.future_task_manager.take() {
            let (sender, receiver) = futures::channel::oneshot::channel();
            let handle = crate::runtime::spawn(async move {
                future::select(stream.for_each(|_| future::ready(())), receiver).await;
            });
            inner.wait_handle.push((Some(sender), handle));
            inner.init_proto_handles();
        }

        crate::runtime::spawn(async move { inner.run().await });

        while let Some(s) = self.recv.next().await {
            match s {
                ServiceEventAndError::Event {
                    event,
                    wait_response,
                } => {
                    self.handle
                        .handle_event(&mut self.service_context, event)
                        .await;
                    if let Some(tx) = wait_response {
                        let _ignore = tx.send(());
                    }
                }
                ServiceEventAndError::Error(e) => {
                    self.handle.handle_error(&mut self.service_context, e).await
                }
                ServiceEventAndError::Update { listen_addrs } => {
                    self.service_context.update_listens(listen_addrs)
                }
            }
        }
    }
}

impl<K> InnerService<K>
where
    K: KeyProvider,
{
    #[cfg(not(target_family = "wasm"))]
    fn spawn_listener(&mut self, incoming: MultiIncoming, listen_address: Multiaddr) {
        let listener = Listener {
            inner: incoming,
            handshake_type: self.handshake_type.clone(),
            event_sender: self.session_event_sender.clone(),
            max_frame_length: self.config.max_frame_length,
            timeout: self.config.timeout.timeout,
            listen_addr: listen_address,
            future_task_sender: self.future_task_sender.clone(),
            listens_upgrade_modes: self.multi_transport.listens_upgrade_modes.clone(),
        };
        let mut sender = self.future_task_sender.clone();
        crate::runtime::spawn(async move {
            let res = sender
                .send(Box::pin(listener.for_each(|_| future::ready(()))))
                .await;
            if res.is_err() {
                trace!("spawn listener fail")
            }
        });
    }

    /// Use by inner
    fn listen_inner(&mut self, address: Multiaddr) -> Result<()> {
        #[cfg(feature = "quic")]
        if matches!(find_type(&address), TransportType::QuicV1) {
            return self.listen_inner_quic(address);
        }

        let listen_future = self.multi_transport.clone().listen(address.clone())?;

        #[cfg(not(target_family = "wasm"))]
        {
            let mut sender = self.session_event_sender.clone();
            let task = async move {
                let result = listen_future.await;
                let event = match result {
                    Ok((addr, incoming)) => SessionEvent::ListenStart {
                        listen_address: addr,
                        incoming,
                    },
                    Err(error) => SessionEvent::ListenError { address, error },
                };
                if let Err(err) = sender.send(event).await {
                    error!("Listen address result send back error: {:?}", err);
                }
            };
            let mut sender = self.future_task_sender.clone();
            crate::runtime::spawn(async move {
                let _ignore = sender.send(Box::pin(task)).await;
            });

            self.state.increase();
        }

        Ok(())
    }

    /// Use by inner
    #[inline(always)]
    fn dial_inner(&mut self, address: Multiaddr, target: TargetProtocol) -> Result<()> {
        #[cfg(feature = "quic")]
        if matches!(find_type(&address), TransportType::QuicV1) {
            return self.dial_inner_quic(address, target);
        }

        let dial_future = self.multi_transport.clone().dial(address.clone())?;
        self.dial_protocols.insert(address.clone(), target);

        let handshake_type = self.handshake_type.clone();
        let timeout = self.config.timeout.timeout;
        let max_frame_length = self.config.max_frame_length;

        let mut sender = self.session_event_sender.clone();
        let task = async move {
            let result = dial_future.await;

            match result {
                Ok((addr, incoming)) => {
                    HandshakeContext {
                        ty: SessionType::Outbound,
                        remote_address: addr,
                        listen_address: None,
                        handshake_type,
                        event_sender: sender,
                        max_frame_length,
                        timeout,
                    }
                    .handshake(incoming)
                    .await;
                }
                Err(error) => {
                    if let Err(err) = sender
                        .send(SessionEvent::DialError { address, error })
                        .await
                    {
                        error!("dial address result send back error: {:?}", err);
                    }
                }
            };
        };

        let mut sender = self.future_task_sender.clone();
        crate::runtime::spawn(async move {
            let _ignore = sender.send(Box::pin(task)).await;
        });
        self.state.increase();
        Ok(())
    }

    /// Resolve the QUIC endpoint slot for an operation on `address`,
    /// translating each [`QuicEndpointSlot`] state into a distinct
    /// user-visible error:
    ///
    /// | Slot                         | Surfaced error                                |
    /// |------------------------------|-----------------------------------------------|
    /// | `Ready(ep)`                  | `Ok(ep)`                                      |
    /// | `NotRequested`               | `TransportErrorKind::NotSupported(addr)`      |
    /// | `NotConfigured`              | `QuicError(QuicErrorKind::NotConfigured)`     |
    /// | `Misconfigured(msg)`         | `QuicError(QuicErrorKind::Misconfigured(_))`  |
    #[cfg(feature = "quic")]
    fn resolve_quic_endpoint(&self, address: &Multiaddr) -> Result<Arc<dyn QuicEndpointHandle>> {
        match &self.quic_endpoint {
            QuicEndpointSlot::Ready(ep) => Ok(ep.clone()),
            QuicEndpointSlot::NotRequested => {
                Err(TransportErrorKind::NotSupported(address.clone()))
            }
            QuicEndpointSlot::NotConfigured => Err(TransportErrorKind::QuicError(
                crate::quic::error::QuicErrorKind::NotConfigured,
            )),
            QuicEndpointSlot::Misconfigured(msg) => Err(TransportErrorKind::QuicError(
                crate::quic::error::QuicErrorKind::Misconfigured(msg.clone()),
            )),
        }
    }

    /// QUIC dial path: bypass `MultiTransport` (which only handles byte
    /// streams) and drive [`crate::quic::endpoint::QuicEndpoint::dial`]
    /// asynchronously, surfacing the result via
    /// [`SessionEvent::QuicListenAccepted`] for unified registration.
    #[cfg(feature = "quic")]
    fn dial_inner_quic(&mut self, address: Multiaddr, target: TargetProtocol) -> Result<()> {
        let endpoint = self.resolve_quic_endpoint(&address)?;

        self.dial_protocols.insert(address.clone(), target);

        let mut sender = self.session_event_sender.clone();
        let task = async move {
            match endpoint.dial_dyn(address.clone()).await {
                Ok(handshake) => {
                    let public_key = handshake.remote_pubkey().clone();
                    let event = SessionEvent::QuicListenAccepted(QuicListenAccepted {
                        session: handshake,
                        public_key,
                        address,
                        listen_address: None,
                        ty: SessionType::Outbound,
                    });
                    if let Err(err) = sender.send(event).await {
                        error!("quic dial result send back error: {:?}", err);
                    }
                }
                Err(error) => {
                    let event = SessionEvent::DialError {
                        address,
                        error: TransportErrorKind::QuicError(error),
                    };
                    if let Err(err) = sender.send(event).await {
                        error!("quic dial error send back error: {:?}", err);
                    }
                }
            }
        };

        let mut sender = self.future_task_sender.clone();
        crate::runtime::spawn(async move {
            let _ignore = sender.send(Box::pin(task)).await;
        });
        self.state.increase();
        Ok(())
    }

    /// Public-API `Service::listen` counterpart for QUIC: bind synchronously
    /// (so the caller learns the bound port immediately) and then spawn the
    /// accept loop directly. Mirrors the structure of the non-QUIC branch
    /// in [`Service::listen`].
    #[cfg(feature = "quic")]
    async fn listen_quic(&mut self, address: Multiaddr) -> Result<Multiaddr> {
        let endpoint = self.resolve_quic_endpoint(&address)?;

        let listener = endpoint
            .listen_dyn(address.clone())
            .map_err(TransportErrorKind::QuicError)?;

        let listen_address = listener.listen_addr().clone();

        let _ignore = self
            .handle_sender
            .send(
                ServiceEvent::ListenStarted {
                    address: listen_address.clone(),
                }
                .into(),
            )
            .await;

        self.listens.insert(listen_address.clone());

        let mut sender = self.session_event_sender.clone();
        let listen_addr_for_loop = listen_address.clone();
        let task = async move {
            loop {
                match listener.accept().await {
                    Ok(Some((remote_addr, handshake))) => {
                        let public_key = handshake.remote_pubkey().clone();
                        let event = SessionEvent::QuicListenAccepted(QuicListenAccepted {
                            session: handshake,
                            public_key,
                            address: remote_addr,
                            listen_address: Some(listen_addr_for_loop.clone()),
                            ty: SessionType::Inbound,
                        });
                        if sender.send(event).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    // Per-connection handshake failure (bad cert, peer-id
                    // mismatch, dropped client, …). The endpoint is still
                    // alive — log and keep accepting.
                    Err(error) => {
                        log::debug!(
                            "quic accept handshake failed: {:?} for address {:?}",
                            error,
                            listen_addr_for_loop
                        );
                    }
                }
            }
        };
        let mut future_sender = self.future_task_sender.clone();
        crate::runtime::spawn(async move {
            let _ignore = future_sender.send(Box::pin(task)).await;
        });

        Ok(listen_address)
    }

    /// QUIC listen path: bind a QUIC server endpoint and spawn an accept
    /// loop that emits [`SessionEvent::QuicListenAccepted`] for each
    /// successfully-handshaken inbound connection.
    #[cfg(feature = "quic")]
    fn listen_inner_quic(&mut self, address: Multiaddr) -> Result<()> {
        let endpoint = self.resolve_quic_endpoint(&address)?;

        let listener = match endpoint.listen_dyn(address.clone()) {
            Ok(l) => l,
            Err(error) => {
                let mut sender = self.session_event_sender.clone();
                let event = SessionEvent::ListenError {
                    address,
                    error: TransportErrorKind::QuicError(error),
                };
                let mut future_sender = self.future_task_sender.clone();
                crate::runtime::spawn(async move {
                    let _ignore = future_sender
                        .send(Box::pin(async move {
                            let _ignore = sender.send(event).await;
                        }))
                        .await;
                });
                self.state.increase();
                return Ok(());
            }
        };

        let listen_address = listener.listen_addr().clone();
        let mut sender = self.session_event_sender.clone();

        let listen_address_for_start = listen_address.clone();
        let task = async move {
            // Tell the service main loop the listen completed.
            if let Err(err) = sender
                .send(SessionEvent::ListenStart {
                    listen_address: listen_address_for_start.clone(),
                    incoming: MultiIncoming::TcpUpgrade,
                })
                .await
            {
                error!("quic listen start send back error: {:?}", err);
                return;
            }

            // Drive the accept loop until the endpoint is closed.
            loop {
                match listener.accept().await {
                    Ok(Some((remote_addr, handshake))) => {
                        let public_key = handshake.remote_pubkey().clone();
                        let event = SessionEvent::QuicListenAccepted(QuicListenAccepted {
                            session: handshake,
                            public_key,
                            address: remote_addr,
                            listen_address: Some(listen_address.clone()),
                            ty: SessionType::Inbound,
                        });
                        if sender.send(event).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    // Per-connection handshake failure; endpoint is still
                    // alive — log and keep accepting.
                    Err(error) => {
                        log::debug!(
                            "quic accept handshake failed: {:?} for address {:?}",
                            error,
                            listen_address_for_start
                        );
                    }
                }
            }
        };

        let mut future_sender = self.future_task_sender.clone();
        crate::runtime::spawn(async move {
            let _ignore = future_sender.send(Box::pin(task)).await;
        });
        self.state.increase();
        Ok(())
    }

    /// Spawn protocol handle
    #[inline]
    fn session_handles_open(
        &mut self,
        id: SessionId,
    ) -> Vec<(
        Option<futures::channel::oneshot::Sender<()>>,
        crate::runtime::JoinHandle<()>,
    )> {
        let mut handles = Vec::new();
        for (proto_id, meta) in self.protocol_configs.iter_mut() {
            if let ProtocolHandle::Callback(handle) = meta.session_handle() {
                if let Some(session_control) = self.sessions.get(&id) {
                    debug!("init session [{}] level proto [{}] handle", id, proto_id);
                    let (sender, receiver) = mpsc::channel(self.config.session_config.channel_size);
                    self.session_proto_handles.insert((id, *proto_id), sender);

                    let mut stream = SessionProtocolStream::new(
                        handle,
                        self.service_context.clone_self(),
                        Arc::clone(&session_control.inner),
                        receiver,
                        *proto_id,
                        self.session_event_sender.clone(),
                        (self.shutdown.clone(), self.future_task_sender.clone()),
                    );
                    let (sender, receiver) = futures::channel::oneshot::channel();
                    let handle = crate::runtime::spawn(async move {
                        stream.run(receiver).await;
                    });
                    handles.push((Some(sender), handle));
                }
            } else {
                debug!("can't find proto [{}] session handle", proto_id);
            }
        }
        handles
    }

    async fn handle_message(
        &mut self,
        target: TargetSession,
        proto_id: ProtocolId,
        priority: Priority,
        data: Bytes,
    ) {
        let data = match self.before_sends.get(&proto_id) {
            Some(function) => function(data),
            None => data,
        };

        match target {
            // Send data to the specified protocol for the specified session.
            TargetSession::Single(id) => {
                if let Some(control) = self.sessions.get_mut(&id) {
                    control.inner.incr_pending_data_size(data.len());
                    let _ignore = control
                        .send(priority, SessionEvent::ProtocolMessage { proto_id, data })
                        .await;
                }
            }
            TargetSession::Multi(iter) => {
                for id in iter {
                    if let Some(control) = self.sessions.get_mut(&id) {
                        control.inner.incr_pending_data_size(data.len());
                        let _ignore = control
                            .send(
                                priority,
                                SessionEvent::ProtocolMessage {
                                    proto_id,
                                    data: data.clone(),
                                },
                            )
                            .await;
                    }
                }
            }
            // Send data to the specified protocol for the specified sessions.
            TargetSession::Filter(mut filter) => {
                for (id, control) in self.sessions.iter_mut().filter(|(id, _)| filter(id)) {
                    debug!(
                        "send message to session [{}], proto [{}], data len: {}",
                        id,
                        proto_id,
                        data.len()
                    );
                    control.inner.incr_pending_data_size(data.len());
                    let _ignore = control
                        .send(
                            priority,
                            SessionEvent::ProtocolMessage {
                                proto_id,
                                data: data.clone(),
                            },
                        )
                        .await;
                }
            }
            // Broadcast data for a specified protocol.
            TargetSession::All => {
                debug!(
                    "broadcast message, peer count: {}, proto_id: {}, data len: {}",
                    self.sessions.len(),
                    proto_id,
                    data.len()
                );
                for control in self.sessions.values_mut() {
                    control.inner.incr_pending_data_size(data.len());
                    let _ignore = control
                        .send(
                            priority,
                            SessionEvent::ProtocolMessage {
                                proto_id,
                                data: data.clone(),
                            },
                        )
                        .await;
                }
            }
        }
    }

    /// Handshake
    #[inline]
    fn handshake<H>(
        &mut self,
        socket: H,
        ty: SessionType,
        remote_address: Multiaddr,
        listen_address: Option<Multiaddr>,
    ) where
        H: AsyncRead + AsyncWrite + Send + 'static + Unpin,
    {
        let handshake_task = HandshakeContext {
            ty,
            remote_address,
            listen_address,
            handshake_type: self.handshake_type.clone(),
            event_sender: self.session_event_sender.clone(),
            max_frame_length: self.config.max_frame_length,
            timeout: self.config.timeout.timeout,
        }
        .handshake(socket);

        let mut future_task_sender = self.future_task_sender.clone();

        crate::runtime::spawn(async move {
            if future_task_sender
                .send(Box::pin(handshake_task))
                .await
                .is_err()
            {
                trace!("handshake send err")
            }
        });
    }

    fn generate_next_session(&mut self) {
        loop {
            self.next_session = self.next_session.wrapping_add(1);
            if !self.sessions.contains_key(&self.next_session) {
                break;
            }
        }
    }

    fn reached_max_connection_limit(&self) -> bool {
        self.sessions
            .len()
            .checked_add(self.state.into_inner().unwrap_or_default())
            .map(|count| self.config.max_connection_number <= count)
            .unwrap_or(true)
    }

    /// Common session-registration steps shared by yamux and QUIC paths
    /// (steps 1–5 of `session_open`):
    /// 1. duplicate-connection check (by remote public key)
    /// 2. /p2p/<peer_id> validation
    /// 3. SessionId assignment
    /// 4. SessionContext + SessionController construction
    /// 5. session-protocol handle init + SessionMeta build + emit `SessionOpen`
    ///
    /// Returns `None` if the session was rejected (duplicate / peer-id
    /// mismatch); otherwise returns a [`SessionOpenContext`] that the caller
    /// uses to perform step 6 (constructing the per-multiplexer session loop).
    async fn session_open_common(
        &mut self,
        remote_pubkey: Option<PublicKey>,
        mut address: Multiaddr,
        ty: SessionType,
        listen_addr: Option<Multiaddr>,
    ) -> Option<SessionOpenContext> {
        let target = self
            .dial_protocols
            .remove(&address)
            .unwrap_or(TargetProtocol::All);
        if let Some(ref key) = remote_pubkey {
            // If the public key exists, the connection has been established
            // and then the useless connection needs to be closed.
            match self
                .sessions
                .values()
                .find(|&context| context.inner.remote_pubkey.as_ref() == Some(key))
            {
                Some(context) => {
                    trace!("Connected to the connected node");
                    if ty.is_outbound() {
                        let _ignore = self
                            .handle_sender
                            .send(ServiceEventAndError::Error(ServiceError::DialerError {
                                error: DialerErrorKind::RepeatedConnection(context.inner.id),
                                address,
                            }))
                            .await;
                    } else {
                        let _ignore = self
                            .handle_sender
                            .send(ServiceEventAndError::Error(ServiceError::ListenError {
                                error: ListenErrorKind::RepeatedConnection(context.inner.id),
                                address: listen_addr.expect("listen address must exist"),
                            }))
                            .await;
                    }
                    return None;
                }
                None => {
                    // if peer id doesn't match return an error
                    if let Some(peer_id) = extract_peer_id(&address) {
                        if key.peer_id() != peer_id {
                            trace!("Peer id not match");
                            let _ignore = self
                                .handle_sender
                                .send(ServiceEventAndError::Error(ServiceError::DialerError {
                                    error: DialerErrorKind::PeerIdNotMatch,
                                    address,
                                }))
                                .await;
                            return None;
                        }
                    } else {
                        address.push(Protocol::P2P(Cow::Owned(key.peer_id().into_bytes())))
                    }
                }
            }
        }

        self.generate_next_session();

        let session_closed = Arc::new(AtomicBool::new(false));
        let pending_data_size = Arc::new(AtomicUsize::new(0));
        let (service_event_sender, service_event_receiver) =
            priority_mpsc::channel(self.config.session_config.channel_size);
        let session_control = SessionController::new(
            service_event_sender.clone(),
            Arc::new(SessionContext::new(
                self.next_session,
                address,
                ty,
                remote_pubkey,
                session_closed,
                pending_data_size,
            )),
        );

        let session_context = session_control.inner.clone();

        // must insert here, otherwise, the session protocol handle cannot be opened
        self.sessions
            .insert(session_control.inner.id, session_control);

        // Open all session protocol handles
        let handles = self.session_handles_open(self.next_session);

        let mut by_name = HashMap::with_capacity(self.protocol_configs.len());
        let mut by_id =
            HashMap::with_capacity_and_hasher(self.protocol_configs.len(), Default::default());
        self.protocol_configs.iter().for_each(|(key, value)| {
            by_name.insert(value.name(), value.inner.clone());
            by_id.insert(*key, value.inner.clone());
        });

        let meta = SessionMeta::new(
            self.config.timeout.timeout,
            session_context.clone(),
            service_event_sender,
            self.service_context.control().clone(),
        )
        .protocol_by_name(by_name)
        .protocol_by_id(by_id)
        .config(self.config.session_config)
        .keep_buffer(self.config.keep_buffer)
        .service_proto_senders(
            self.service_proto_handles
                .clone()
                .into_iter()
                .map(|(k, v)| (k, Buffer::new(v)))
                .collect(),
        )
        .session_senders(
            self.session_proto_handles
                .iter()
                .filter_map(|((session_id, key), value)| {
                    if *session_id == self.next_session {
                        Some((*key, Buffer::new(value.clone())))
                    } else {
                        None
                    }
                })
                .collect(),
        )
        .session_proto_handles(handles);

        // session open event must be notified first, and then the protocol is enabled
        let (tx, rx) = futures::channel::oneshot::channel();
        let _ignore = self
            .handle_sender
            .send(
                Into::<ServiceEventAndError>::into(ServiceEvent::SessionOpen {
                    session_context: session_context.clone(),
                })
                .wait_response(tx),
            )
            .await;
        // Don't care about it's drop or response
        let _ignore = rx.await;

        Some(SessionOpenContext {
            target,
            meta,
            service_event_receiver,
        })
    }

    /// Session open (classic / yamux path)
    #[inline]
    async fn session_open<H>(
        &mut self,
        handle: H,
        remote_pubkey: Option<PublicKey>,
        address: Multiaddr,
        ty: SessionType,
        listen_addr: Option<Multiaddr>,
    ) where
        H: AsyncRead + AsyncWrite + Send + 'static + Unpin,
    {
        let ctx = match self
            .session_open_common(remote_pubkey, address, ty, listen_addr)
            .await
        {
            Some(c) => c,
            None => {
                // Rejected (duplicate / peer-id mismatch); drop the handle immediately
                // so the underlying socket FD and buffers are released without spawning
                // a detached shutdown task that can hang on a stalled peer.
                drop(handle);
                return;
            }
        };

        let mut session = Session::new(
            handle,
            self.session_event_sender.clone(),
            ctx.service_event_receiver,
            ctx.meta,
            self.future_task_sender.clone(),
        );

        if ty.is_outbound() {
            self.open_target_protocols(&mut session, ctx.target, |s, name| {
                s.open_proto_stream(name)
            });
        }

        crate::runtime::spawn(session.for_each(|_| future::ready(())));
    }

    /// Session open (QUIC path).
    ///
    /// Mirrors [`Self::session_open`] but consumes a [`crate::quic::session::QuicHandshake`]
    /// (TLS + tentacle identity already validated) instead of a raw byte stream,
    /// and starts a [`crate::quic::session::QuicSession`] loop instead of the
    /// yamux-backed [`Session`].
    #[cfg(feature = "quic")]
    async fn quic_session_open(
        &mut self,
        quic_handshake: crate::quic::session::QuicHandshake,
        remote_pubkey: PublicKey,
        address: Multiaddr,
        ty: SessionType,
        listen_addr: Option<Multiaddr>,
    ) {
        let ctx = match self
            .session_open_common(Some(remote_pubkey.clone()), address, ty, listen_addr)
            .await
        {
            Some(c) => c,
            None => {
                quic_handshake.connection().close(0u32.into(), b"rejected");
                return;
            }
        };

        let (conn, _pubkey) = quic_handshake.into_inner();
        let mut session = QuicSession::new(
            conn,
            remote_pubkey,
            self.session_event_sender.clone(),
            ctx.service_event_receiver,
            ctx.meta,
            self.future_task_sender.clone(),
        );

        if ty.is_outbound() {
            self.open_target_protocols(&mut session, ctx.target, |s, name| {
                s.open_proto_stream(name)
            });
        }

        crate::runtime::spawn(session.for_each(|_| future::ready(())));
    }

    #[inline]
    fn open_target_protocols<S>(
        &self,
        session: &mut S,
        target: TargetProtocol,
        mut opener: impl FnMut(&mut S, &str),
    ) {
        match target {
            TargetProtocol::All => {
                self.protocol_configs
                    .values()
                    .for_each(|meta| opener(session, &meta.name()));
            }
            TargetProtocol::Single(proto_id) => {
                if let Some(meta) = self.protocol_configs.get(&proto_id) {
                    opener(session, &meta.name());
                }
            }
            TargetProtocol::Filter(filter) => self
                .protocol_configs
                .iter()
                .filter(|(id, _)| filter(id))
                .for_each(|(_, meta)| opener(session, &meta.name())),
        }
    }

    /// Close the specified session, clean up the handle
    #[inline]
    async fn session_close(&mut self, id: SessionId, source: Source) {
        if source == Source::External {
            if let Some(control) = self.sessions.get_mut(&id) {
                debug!("try close service session [{}] ", id);
                let _ignore = control
                    .send(Priority::High, SessionEvent::SessionClose { id })
                    .await;
            }
            return;
        }

        debug!("close service session [{}]", id);

        // clean session proto handles sender
        self.session_proto_handles.retain(|key, _| id != key.0);

        if let Some(session_control) = self.sessions.remove(&id) {
            // Service handle processing flow
            let _ignore = self
                .handle_sender
                .send(
                    ServiceEvent::SessionClose {
                        session_context: session_control.inner,
                    }
                    .into(),
                )
                .await;
        }
    }

    /// Open the handle corresponding to the protocol
    #[inline]
    async fn protocol_open(&mut self, id: SessionId, proto_id: ProtocolId) {
        if let Some(control) = self.sessions.get_mut(&id) {
            debug!("try open session [{}] proto [{}]", id, proto_id);
            let _ignore = control
                .send(Priority::High, SessionEvent::ProtocolOpen { proto_id })
                .await;
        }
    }

    /// Protocol stream is closed, clean up data
    #[inline]
    async fn protocol_close(&mut self, session_id: SessionId, proto_id: ProtocolId) {
        if let Some(control) = self.sessions.get_mut(&session_id) {
            debug!("try close session [{}] proto [{}]", session_id, proto_id);
            let _ignore = control
                .send(Priority::High, SessionEvent::ProtocolClose { proto_id })
                .await;
        }
    }

    #[inline]
    fn send_future_task(&mut self, task: BoxedFutureTask) {
        let mut sender = self.future_task_sender.clone();
        crate::runtime::spawn(async move {
            let _ignore = sender.send(task).await;
        });
    }

    fn init_proto_handles(&mut self) {
        for (proto_id, meta) in self.protocol_configs.iter_mut() {
            if let ProtocolHandle::Callback(handle) = meta.service_handle() {
                debug!("init service level [{}] proto handle", proto_id);
                let (sender, receiver) = mpsc::channel(self.config.session_config.channel_size);
                self.service_proto_handles.insert(*proto_id, sender);

                let mut stream = ServiceProtocolStream::new(
                    handle,
                    self.service_context.clone_self(),
                    receiver,
                    *proto_id,
                    self.session_event_sender.clone(),
                    (self.shutdown.clone(), self.future_task_sender.clone()),
                );
                let (sender, receiver) = futures::channel::oneshot::channel();
                let handle = crate::runtime::spawn(async move {
                    stream.handle_event(ServiceProtocolEvent::Init).await;
                    stream.run(receiver).await;
                });
                self.wait_handle.push((Some(sender), handle));
            } else {
                debug!("can't find proto [{}] service handle", proto_id);
            }
            if let Some(function) = meta.before_send.take() {
                self.before_sends.insert(*proto_id, function);
            }
        }
    }

    /// When listen update, call here
    #[cfg(not(target_family = "wasm"))]
    #[inline]
    async fn try_update_listens(&mut self) {
        #[cfg(feature = "upnp")]
        if let Some(client) = self.igd_client.as_mut() {
            client.process_only_leases_support()
        }
        if self.listens.len() == self.service_context.listens().len() {
            return;
        }
        let new_listens = self.listens.iter().cloned().collect::<Vec<Multiaddr>>();
        self.service_context.update_listens(new_listens.clone());

        let mut error = false;

        let _ignore = self
            .handle_sender
            .send(ServiceEventAndError::Update {
                listen_addrs: new_listens.clone(),
            })
            .await;

        for (proto_id, sender) in self.service_proto_handles.iter_mut() {
            if sender
                .send(ServiceProtocolEvent::Update {
                    listen_addrs: new_listens.clone(),
                })
                .await
                .is_err()
            {
                let _ignore = self
                    .handle_sender
                    .send(
                        ServiceError::ProtocolHandleError {
                            proto_id: *proto_id,
                            error: ProtocolHandleErrorKind::AbnormallyClosed(None),
                        }
                        .into(),
                    )
                    .await;
                error = true;
            }
        }

        for ((session_id, proto_id), sender) in self.session_proto_handles.iter_mut() {
            if sender
                .send(SessionProtocolEvent::Update {
                    listen_addrs: new_listens.clone(),
                })
                .await
                .is_err()
            {
                error = true;
                let _ignore = self
                    .handle_sender
                    .send(
                        ServiceError::ProtocolHandleError {
                            proto_id: *proto_id,
                            error: ProtocolHandleErrorKind::AbnormallyClosed(Some(*session_id)),
                        }
                        .into(),
                    )
                    .await;
            }
        }

        if error {
            // if handle panic, close service
            self.handle_service_task(ServiceTask::Shutdown(false), Priority::High)
                .await;
        }
    }

    /// Handling various events uploaded by the session
    async fn handle_session_event(&mut self, event: SessionEvent) {
        match event {
            SessionEvent::SessionClose { id } => self.session_close(id, Source::Internal).await,
            SessionEvent::HandshakeSuccess {
                handle,
                public_key,
                address,
                ty,
                listen_address,
            } => {
                if ty.is_outbound() {
                    self.state.decrease();
                }
                if !self.reached_max_connection_limit() {
                    self.session_open(handle, public_key, address, ty, listen_address)
                        .await;
                }
            }
            #[cfg(feature = "quic")]
            SessionEvent::QuicListenAccepted(accepted) => {
                if accepted.ty.is_outbound() {
                    self.state.decrease();
                }
                if !self.reached_max_connection_limit() {
                    self.quic_session_open(
                        accepted.session,
                        accepted.public_key,
                        accepted.address,
                        accepted.ty,
                        accepted.listen_address,
                    )
                    .await;
                } else {
                    accepted
                        .session
                        .connection()
                        .close(0u32.into(), b"capacity");
                }
            }
            SessionEvent::HandshakeError { ty, error, address } => {
                if ty.is_outbound() {
                    self.state.decrease();
                    self.dial_protocols.remove(&address);
                    let _ignore = self
                        .handle_sender
                        .send(
                            ServiceError::DialerError {
                                address,
                                error: DialerErrorKind::HandshakeError(error),
                            }
                            .into(),
                        )
                        .await;
                }
            }
            SessionEvent::ProtocolMessage { .. }
            | SessionEvent::ProtocolOpen { .. }
            | SessionEvent::ProtocolClose { .. } => unreachable!(),
            SessionEvent::ProtocolSelectError { id, proto_name } => {
                if let Some(session_control) = self.sessions.get(&id) {
                    let _ignore = self
                        .handle_sender
                        .send(
                            ServiceError::ProtocolSelectError {
                                proto_name,
                                session_context: Arc::clone(&session_control.inner),
                            }
                            .into(),
                        )
                        .await;
                }
            }
            SessionEvent::ProtocolError {
                id,
                proto_id,
                error,
            } => {
                let _ignore = self
                    .handle_sender
                    .send(
                        ServiceError::ProtocolError {
                            id,
                            proto_id,
                            error,
                        }
                        .into(),
                    )
                    .await;
            }
            SessionEvent::DialError { address, error } => {
                self.state.decrease();
                self.dial_protocols.remove(&address);
                let _ignore = self
                    .handle_sender
                    .send(
                        ServiceError::DialerError {
                            address,
                            error: DialerErrorKind::TransportError(error),
                        }
                        .into(),
                    )
                    .await;
            }
            #[cfg(not(target_family = "wasm"))]
            SessionEvent::ListenError { address, error } => {
                let _ignore = self
                    .handle_sender
                    .send(
                        ServiceError::ListenError {
                            address: address.clone(),
                            error: ListenErrorKind::TransportError(error),
                        }
                        .into(),
                    )
                    .await;
                if self.listens.remove(&address) {
                    #[cfg(feature = "upnp")]
                    if let Some(ref mut client) = self.igd_client {
                        client.remove(&address);
                    }
                    self.try_update_listens().await;
                    let _ignore = self
                        .handle_sender
                        .send(ServiceEvent::ListenClose { address }.into())
                        .await;
                } else {
                    // try start listen error
                    self.state.decrease();
                }
            }
            SessionEvent::SessionTimeout { id } => {
                if let Some(session_control) = self.sessions.get(&id) {
                    let _ignore = self
                        .handle_sender
                        .send(
                            ServiceError::SessionTimeout {
                                session_context: Arc::clone(&session_control.inner),
                            }
                            .into(),
                        )
                        .await;
                }
            }
            SessionEvent::MuxerError { id, error } => {
                if let Some(session_control) = self.sessions.get(&id) {
                    let _ignore = self
                        .handle_sender
                        .send(
                            ServiceError::MuxerError {
                                session_context: Arc::clone(&session_control.inner),
                                error,
                            }
                            .into(),
                        )
                        .await;
                }
            }
            #[cfg(not(target_family = "wasm"))]
            SessionEvent::ListenStart {
                listen_address,
                incoming,
            } => {
                let _ignore = self
                    .handle_sender
                    .send(
                        ServiceEvent::ListenStarted {
                            address: listen_address.clone(),
                        }
                        .into(),
                    )
                    .await;
                let clear_addr = listen_address
                    .into_iter()
                    .map(|p| {
                        if let Protocol::Tls(_) = p {
                            Protocol::Tls(Default::default())
                        } else {
                            p
                        }
                    })
                    .collect::<Multiaddr>();
                self.listens.insert(clear_addr);
                self.state.decrease();
                self.try_update_listens().await;
                #[cfg(feature = "upnp")]
                if let Some(client) = self.igd_client.as_mut() {
                    client.register(&listen_address)
                }
                if !matches!(incoming, MultiIncoming::TcpUpgrade) {
                    self.spawn_listener(incoming, listen_address);
                }
            }
            SessionEvent::ProtocolHandleError { error, proto_id } => {
                let _ignore = self
                    .handle_sender
                    .send(ServiceError::ProtocolHandleError { error, proto_id }.into())
                    .await;
                // if handle panic, close service
                self.handle_service_task(ServiceTask::Shutdown(false), Priority::High)
                    .await;
            }
            SessionEvent::ChangeState { id, .. } => {
                if let Some(session) = self.sessions.get(&id) {
                    let _ignore = self
                        .handle_sender
                        .send(
                            ServiceError::SessionBlocked {
                                session_context: session.inner.clone(),
                            }
                            .into(),
                        )
                        .await;
                }
            }
            _ => (),
        }
    }

    /// Handling various tasks sent externally
    #[allow(clippy::needless_collect)]
    async fn handle_service_task(&mut self, event: ServiceTask, priority: Priority) {
        match event {
            ServiceTask::ProtocolMessage {
                target,
                proto_id,
                data,
            } => {
                self.handle_message(target, proto_id, priority, data).await;
            }
            ServiceTask::Dial { address, target } => {
                if !(self.dial_protocols.contains_key(&address)
                    || extract_peer_id(&address)
                        .map(|peer_id| {
                            self.dial_protocols.keys().any(|addr| {
                                if let Some(addr_peer_id) = extract_peer_id(addr) {
                                    addr_peer_id == peer_id
                                } else {
                                    false
                                }
                            })
                        })
                        .unwrap_or_default())
                {
                    if let Err(e) = self.dial_inner(address.clone(), target) {
                        let _ignore = self
                            .handle_sender
                            .send(
                                ServiceError::DialerError {
                                    address,
                                    error: DialerErrorKind::TransportError(e),
                                }
                                .into(),
                            )
                            .await;
                    }
                }
            }
            ServiceTask::Listen { address } => {
                let clear_addr = address
                    .into_iter()
                    .map(|p| {
                        if let Protocol::Tls(_) = p {
                            Protocol::Tls(Default::default())
                        } else {
                            p
                        }
                    })
                    .collect::<Multiaddr>();
                if !self.listens.contains(&clear_addr) {
                    if let Err(e) = self.listen_inner(address.clone()) {
                        let _ignore = self
                            .handle_sender
                            .send(
                                ServiceError::ListenError {
                                    address,
                                    error: ListenErrorKind::TransportError(e),
                                }
                                .into(),
                            )
                            .await;
                    }
                }
            }
            ServiceTask::RawSession {
                remote_address,
                raw_session,
                session_info,
            } => {
                let (ty, listen_addr) = match session_info {
                    RawSessionInfo::Inbound { listen_addr } => {
                        (SessionType::Inbound, Some(listen_addr))
                    }
                    RawSessionInfo::Outbound { target } => {
                        self.dial_protocols.insert(remote_address.clone(), target);
                        self.state.increase();
                        (SessionType::Outbound, None)
                    }
                };
                self.handshake(raw_session, ty, remote_address, listen_addr);
            }
            ServiceTask::Disconnect { session_id } => {
                self.session_close(session_id, Source::External).await
            }
            ServiceTask::FutureTask { task } => {
                self.send_future_task(task);
            }
            ServiceTask::SetProtocolNotify {
                proto_id,
                interval,
                token,
            } => {
                // TODO: if not contains should call handle_error let user know
                if let Some(sender) = self.service_proto_handles.get_mut(&proto_id) {
                    let _ignore = sender
                        .send(ServiceProtocolEvent::SetNotify { interval, token })
                        .await;
                }
            }
            ServiceTask::RemoveProtocolNotify { proto_id, token } => {
                if let Some(sender) = self.service_proto_handles.get_mut(&proto_id) {
                    let _ignore = sender
                        .send(ServiceProtocolEvent::RemoveNotify { token })
                        .await;
                }
            }
            ServiceTask::SetProtocolSessionNotify {
                session_id,
                proto_id,
                interval,
                token,
            } => {
                // TODO: if not contains should call handle_error let user know
                if let Some(sender) = self.session_proto_handles.get_mut(&(session_id, proto_id)) {
                    let _ignore = sender
                        .send(SessionProtocolEvent::SetNotify { interval, token })
                        .await;
                }
            }
            ServiceTask::RemoveProtocolSessionNotify {
                session_id,
                proto_id,
                token,
            } => {
                if let Some(sender) = self.session_proto_handles.get_mut(&(session_id, proto_id)) {
                    let _ignore = sender
                        .send(SessionProtocolEvent::RemoveNotify { token })
                        .await;
                }
            }
            ServiceTask::ProtocolOpen { session_id, target } => match target {
                TargetProtocol::All => {
                    // Borrowed check attack
                    #[allow(clippy::needless_collect)]
                    {
                        let ids = self.protocol_configs.keys().copied().collect::<Vec<_>>();
                        for id in ids {
                            self.protocol_open(session_id, id).await
                        }
                    }
                }
                TargetProtocol::Single(id) => self.protocol_open(session_id, id).await,
                TargetProtocol::Filter(filter) => {
                    let ids = self.protocol_configs.keys().copied().collect::<Vec<_>>();
                    for id in ids.into_iter().filter(filter) {
                        self.protocol_open(session_id, id).await
                    }
                }
            },
            ServiceTask::ProtocolClose {
                session_id,
                proto_id,
            } => self.protocol_close(session_id, proto_id).await,
            ServiceTask::Shutdown(quick) => {
                self.state.pre_shutdown();

                let mut events = futures::stream::iter(
                    self.listens
                        .drain()
                        .map(|address| ServiceEvent::ListenClose { address }.into())
                        .collect::<Vec<_>>(),
                )
                .map(Ok);

                let _ignore = self.handle_sender.send_all(&mut events).await;

                // clear upnp register
                #[cfg(all(not(target_family = "wasm"), feature = "upnp"))]
                if let Some(client) = self.igd_client.as_mut() {
                    client.clear()
                };

                let sessions = self.sessions.keys().cloned().collect::<Vec<SessionId>>();

                if quick {
                    self.service_task_receiver.close();
                    self.session_event_receiver.close();
                    // clean buffer
                    self.service_proto_handles.clear();
                    self.session_proto_handles.clear();

                    // don't care about any session action
                    for i in sessions {
                        self.session_close(i, Source::Internal).await
                    }
                } else {
                    for i in sessions {
                        self.session_close(i, Source::External).await
                    }
                }
            }
        }
    }

    #[cold]
    async fn wait_handle_poll(&mut self) {
        // close user handle first
        self.handle_sender.close_channel();
        for (sender, handle) in self.wait_handle.split_off(0) {
            if let Some(sender) = sender {
                // don't care about it
                let _ignore = sender.send(());
            }
            let _ignore = handle.await;
        }
    }

    /// start service
    pub async fn run(&mut self) {
        loop {
            if self.listens.is_empty() && self.state.is_shutdown() && self.sessions.is_empty() {
                debug!("shutdown because all state is empty head");
                self.shutdown.store(true, Ordering::SeqCst);
                self.wait_handle_poll().await;
                break;
            }

            poll_fn(crate::runtime::poll_proceed).await;
            #[cfg(not(target_family = "wasm"))]
            self.try_update_listens().await;
            tokio::select! {
                Some(event) = self.session_event_receiver.next() => {
                    self.handle_session_event(event).await
                },
                Some((priority, task)) = self.service_task_receiver.next() => {
                    self.handle_service_task(task, priority).await
                }
            }
        }
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;
    use crate::{
        builder::ServiceBuilder,
        secio::SecioKeyPair,
        service::{ServiceError, ServiceEvent},
        traits::ServiceHandle,
    };
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::ReadBuf;

    struct NoopServiceHandle;

    #[async_trait::async_trait]
    impl ServiceHandle for NoopServiceHandle {
        async fn handle_error(&mut self, _context: &mut ServiceContext, _error: ServiceError) {}
        async fn handle_event(&mut self, _context: &mut ServiceContext, _event: ServiceEvent) {}
    }

    struct StalledShutdownStream {
        dropped: Arc<AtomicBool>,
        shutdown_polled: Arc<AtomicBool>,
    }

    impl Drop for StalledShutdownStream {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    impl AsyncRead for StalledShutdownStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for StalledShutdownStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdown_polled.store(true, Ordering::SeqCst);
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn session_open_drops_rejected_handle_immediately_without_stalling_on_shutdown() {
        let local_key = SecioKeyPair::secp256k1_generated();
        let peer_key = SecioKeyPair::secp256k1_generated();
        let other_key = SecioKeyPair::secp256k1_generated();

        let mut service = ServiceBuilder::default()
            .handshake_type(local_key.into())
            .build(NoopServiceHandle);
        let mut inner = service.inner_service.take().unwrap();

        // Register an existing session for `peer_key`.
        let (sess_tx, _sess_rx) = priority_mpsc::channel(8);
        let existing_addr: Multiaddr = format!(
            "/ip4/127.0.0.1/tcp/12345/p2p/{}",
            peer_key.peer_id().to_base58()
        )
        .parse()
        .unwrap();
        let existing_ctx = Arc::new(SessionContext::new(
            SessionId::new(1),
            existing_addr.clone(),
            SessionType::Inbound,
            Some(peer_key.public_key()),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        ));
        inner.sessions.insert(
            SessionId::new(1),
            SessionController::new(sess_tx, existing_ctx),
        );

        // 1. RepeatedConnection rejection must drop `handle` immediately without polling `shutdown`.
        let dup_dropped = Arc::new(AtomicBool::new(false));
        let dup_shutdown_polled = Arc::new(AtomicBool::new(false));
        let dup_stream = StalledShutdownStream {
            dropped: Arc::clone(&dup_dropped),
            shutdown_polled: Arc::clone(&dup_shutdown_polled),
        };
        let listen_addr: Multiaddr = "/ip4/127.0.0.1/tcp/8115/ws".parse().unwrap();
        inner
            .session_open(
                dup_stream,
                Some(peer_key.public_key()),
                existing_addr,
                SessionType::Inbound,
                Some(listen_addr),
            )
            .await;

        assert!(
            dup_dropped.load(Ordering::SeqCst),
            "rejected RepeatedConnection handle must be dropped immediately"
        );
        assert!(
            !dup_shutdown_polled.load(Ordering::SeqCst),
            "rejected RepeatedConnection handle must not spawn an untimed shutdown()"
        );

        // 2. PeerIdNotMatch rejection must also drop `handle` immediately.
        let mismatch_dropped = Arc::new(AtomicBool::new(false));
        let mismatch_shutdown_polled = Arc::new(AtomicBool::new(false));
        let mismatch_stream = StalledShutdownStream {
            dropped: Arc::clone(&mismatch_dropped),
            shutdown_polled: Arc::clone(&mismatch_shutdown_polled),
        };
        let wrong_peer_addr: Multiaddr = format!(
            "/ip4/127.0.0.1/tcp/12346/p2p/{}",
            peer_key.peer_id().to_base58()
        )
        .parse()
        .unwrap();
        inner
            .session_open(
                mismatch_stream,
                Some(other_key.public_key()),
                wrong_peer_addr,
                SessionType::Outbound,
                None,
            )
            .await;

        assert!(
            mismatch_dropped.load(Ordering::SeqCst),
            "rejected PeerIdNotMatch handle must be dropped immediately"
        );
        assert!(
            !mismatch_shutdown_polled.load(Ordering::SeqCst),
            "rejected PeerIdNotMatch handle must not spawn an untimed shutdown()"
        );
    }
}
