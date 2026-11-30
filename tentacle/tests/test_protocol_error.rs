use std::{
    io::{self, ErrorKind},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use tentacle::{
    ProtocolId, SessionId, async_trait,
    builder::{MetaBuilder, ServiceBuilder},
    context::{ProtocolContext, ProtocolContextMutRef, ServiceContext},
    secio::SecioKeyPair,
    service::{ProtocolHandle, ServiceError, ServiceEvent, TargetProtocol, TargetSession},
    traits::{ServiceHandle, ServiceProtocol},
};
use tokio_util::codec::{Decoder, Encoder, LengthDelimitedCodec, length_delimited};

#[derive(Debug)]
struct CustomEncodeError;

impl std::fmt::Display for CustomEncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("local encode failure")
    }
}

impl std::error::Error for CustomEncodeError {}

#[derive(Clone, Debug)]
struct RecordedProtocolError {
    proto_id: ProtocolId,
    kind: ErrorKind,
    is_custom_encode_error: bool,
}

#[derive(Clone, Default)]
struct RecordedServiceEvents {
    protocol_errors: Arc<Mutex<Vec<RecordedProtocolError>>>,
    session_opened: Arc<AtomicBool>,
    session_closed: Arc<AtomicBool>,
}

struct RecordingServiceHandle {
    events: RecordedServiceEvents,
}

#[async_trait]
impl ServiceHandle for RecordingServiceHandle {
    async fn handle_error(&mut self, _control: &mut ServiceContext, error: ServiceError) {
        if let ServiceError::ProtocolError {
            proto_id, error, ..
        } = error
        {
            let is_custom_encode_error =
                error.get_ref().is_some_and(|e| e.is::<CustomEncodeError>());
            self.events
                .protocol_errors
                .lock()
                .unwrap()
                .push(RecordedProtocolError {
                    proto_id,
                    kind: error.kind(),
                    is_custom_encode_error,
                });
        }
    }

    async fn handle_event(&mut self, _control: &mut ServiceContext, event: ServiceEvent) {
        match event {
            ServiceEvent::SessionOpen { .. } => {
                self.events.session_opened.store(true, Ordering::SeqCst);
            }
            ServiceEvent::SessionClose { .. } => {
                self.events.session_closed.store(true, Ordering::SeqCst);
            }
            _ => {}
        }
    }
}

#[derive(Clone, Default)]
struct TrackingState {
    connected: Arc<AtomicUsize>,
    disconnected: Arc<AtomicUsize>,
    received: Arc<AtomicUsize>,
    session_id: Arc<Mutex<Option<SessionId>>>,
}

struct TrackingProtocol {
    state: TrackingState,
}

impl TrackingProtocol {
    fn new() -> (Self, TrackingState) {
        let state = TrackingState::default();
        (
            Self {
                state: state.clone(),
            },
            state,
        )
    }
}

#[async_trait]
impl ServiceProtocol for TrackingProtocol {
    async fn init(&mut self, _context: &mut ProtocolContext) {}

    async fn connected(&mut self, context: ProtocolContextMutRef<'_>, _version: &str) {
        *self.state.session_id.lock().unwrap() = Some(context.session.id);
        self.state.connected.fetch_add(1, Ordering::SeqCst);
    }

    async fn disconnected(&mut self, _context: ProtocolContextMutRef<'_>) {
        self.state.disconnected.fetch_add(1, Ordering::SeqCst);
    }

    async fn received(&mut self, _context: ProtocolContextMutRef<'_>, _data: Bytes) {
        self.state.received.fetch_add(1, Ordering::SeqCst);
    }
}

struct RawBytesCodec;

impl Decoder for RawBytesCodec {
    type Item = BytesMut;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if src.is_empty() {
            Ok(None)
        } else {
            Ok(Some(src.split()))
        }
    }
}

impl Encoder<Bytes> for RawBytesCodec {
    type Error = io::Error;

    fn encode(&mut self, item: Bytes, dst: &mut BytesMut) -> Result<(), Self::Error> {
        dst.extend_from_slice(&item);
        Ok(())
    }
}

/// Thin wrapper around `LengthDelimitedCodec` that signals once partial (incomplete)
/// frame bytes have been buffered by the decoder.
struct ObservingCodec {
    inner: LengthDelimitedCodec,
    partial_seen: Arc<AtomicBool>,
}

impl Decoder for ObservingCodec {
    type Item = BytesMut;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        let res = self.inner.decode(src);
        if matches!(res, Ok(None)) && !src.is_empty() {
            self.partial_seen.store(true, Ordering::SeqCst);
        }
        res
    }

    fn decode_eof(&mut self, buf: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        self.inner.decode_eof(buf)
    }
}

impl Encoder<Bytes> for ObservingCodec {
    type Error = io::Error;

    fn encode(&mut self, item: Bytes, dst: &mut BytesMut) -> Result<(), Self::Error> {
        self.inner.encode(item, dst)
    }
}

/// Codec whose `Encoder::encode` returns `ErrorKind::UnexpectedEof` wrapping
/// `CustomEncodeError` on a trigger payload.
struct FailOnEncodeCodec {
    inner: LengthDelimitedCodec,
    trigger: &'static [u8],
    error_kind: ErrorKind,
}

impl Decoder for FailOnEncodeCodec {
    type Item = BytesMut;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        self.inner.decode(src)
    }
}

impl Encoder<Bytes> for FailOnEncodeCodec {
    type Error = io::Error;

    fn encode(&mut self, item: Bytes, dst: &mut BytesMut) -> Result<(), Self::Error> {
        if item.as_ref() == self.trigger {
            // Write partial bytes before failing to verify Tentacle truncates `dst`
            // back to its pre-encode length and never flushes garbage on close.
            dst.extend_from_slice(b"prefix");
            Err(io::Error::new(self.error_kind, CustomEncodeError))
        } else {
            self.inner.encode(item, dst)
        }
    }
}

/// Custom codec whose `decode_eof` returns `ErrorKind::Other` with bytes remaining in `buf`.
struct CustomEofErrorCodec {
    inner: LengthDelimitedCodec,
    partial_seen: Arc<AtomicBool>,
}

impl Decoder for CustomEofErrorCodec {
    type Item = BytesMut;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        let res = self.inner.decode(src);
        if matches!(res, Ok(None)) && !src.is_empty() {
            self.partial_seen.store(true, Ordering::SeqCst);
        }
        res
    }

    fn decode_eof(&mut self, buf: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        match self.decode(buf)? {
            Some(frame) => Ok(Some(frame)),
            None if buf.is_empty() => Ok(None),
            None => Err(io::Error::other("custom eof error")),
        }
    }
}

impl Encoder<Bytes> for CustomEofErrorCodec {
    type Error = io::Error;

    fn encode(&mut self, item: Bytes, dst: &mut BytesMut) -> Result<(), Self::Error> {
        self.inner.encode(item, dst)
    }
}

fn run_protocol_error_delivery_test(secio: bool) {
    let proto_id = ProtocolId::new(1);
    let server_events = RecordedServiceEvents::default();
    let (server_proto, server_state) = TrackingProtocol::new();
    let server_meta = MetaBuilder::new()
        .id(proto_id)
        .codec(|| {
            Box::new(
                length_delimited::Builder::new()
                    .max_frame_length(128)
                    .new_codec(),
            )
        })
        .service_handle(move || ProtocolHandle::Callback(Box::new(server_proto)))
        .build();

    // Intentionally keep default `keep_buffer(false)`.
    let server_builder = ServiceBuilder::default()
        .insert_protocol(server_meta)
        .forever(true);
    let mut server = if secio {
        server_builder
            .handshake_type(SecioKeyPair::secp256k1_generated().into())
            .build(RecordingServiceHandle {
                events: server_events.clone(),
            })
    } else {
        server_builder.build(RecordingServiceHandle {
            events: server_events.clone(),
        })
    };

    let (client_proto, client_state) = TrackingProtocol::new();
    let client_meta = MetaBuilder::new()
        .id(proto_id)
        .codec(|| {
            Box::new(
                length_delimited::Builder::new()
                    .max_frame_length(1024)
                    .new_codec(),
            )
        })
        .service_handle(move || ProtocolHandle::Callback(Box::new(client_proto)))
        .build();
    let client_builder = ServiceBuilder::default()
        .insert_protocol(client_meta)
        .forever(true);
    let mut client = if secio {
        client_builder
            .handshake_type(SecioKeyPair::secp256k1_generated().into())
            .build(())
    } else {
        client_builder.build(())
    };
    let client_control = client.control().to_owned();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let listen_addr = server
            .listen("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .await
            .unwrap();

        let server_task = tokio::spawn(async move { server.run().await });
        let client_task = tokio::spawn(async move { client.run().await });

        client_control
            .dial(listen_addr, TargetProtocol::Single(proto_id))
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while server_state.connected.load(Ordering::SeqCst) < 1
            || client_state.connected.load(Ordering::SeqCst) < 1
        {
            assert!(Instant::now() < deadline, "client failed to connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // 1. Valid frame is delivered normally.
        client_control
            .filter_broadcast(TargetSession::All, proto_id, Bytes::from_static(b"ok"))
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while server_state.received.load(Ordering::SeqCst) < 1 {
            assert!(Instant::now() < deadline, "server missed valid frame");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // 2. Oversized frame exceeds server's 128-byte limit -> must deliver
        // `ServiceError::ProtocolError(InvalidData)` even with default `keep_buffer(false)`.
        client_control
            .filter_broadcast(TargetSession::All, proto_id, Bytes::from(vec![0x5a; 512]))
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let err_len = server_events.protocol_errors.lock().unwrap().len();
            let disc = server_state.disconnected.load(Ordering::SeqCst);
            if err_len >= 1 && disc >= 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected ProtocolError and disconnect (errors={err_len}, disconnected={disc})"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Allow any duplicate close task to run if one were erroneously spawned.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let errors = server_events.protocol_errors.lock().unwrap().clone();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].proto_id, proto_id);
        assert_eq!(errors[0].kind, ErrorKind::InvalidData);
        assert_eq!(server_state.received.load(Ordering::SeqCst), 1);
        assert_eq!(
            server_state.disconnected.load(Ordering::SeqCst),
            1,
            "disconnected must fire exactly once on protocol error"
        );

        server_task.abort();
        client_task.abort();
    });
}

#[test]
fn test_protocol_error_delivered_with_default_keep_buffer_false_secio() {
    run_protocol_error_delivery_test(true);
}

#[test]
fn test_protocol_error_delivered_with_default_keep_buffer_false_no_secio() {
    run_protocol_error_delivery_test(false);
}

fn run_before_receive_error_test(error_kind: ErrorKind) {
    let proto_id = ProtocolId::new(1);
    let server_events = RecordedServiceEvents::default();
    let (server_proto, server_state) = TrackingProtocol::new();
    let server_meta = MetaBuilder::new()
        .id(proto_id)
        .before_receive(move || {
            Some(Box::new(move |data: BytesMut| {
                if data.as_ref() == b"bad" {
                    Err(io::Error::new(error_kind, "bad payload"))
                } else {
                    Ok(data.freeze())
                }
            }))
        })
        .service_handle(move || ProtocolHandle::Callback(Box::new(server_proto)))
        .build();

    let mut server = ServiceBuilder::default()
        .insert_protocol(server_meta)
        .forever(true)
        .handshake_type(SecioKeyPair::secp256k1_generated().into())
        .build(RecordingServiceHandle {
            events: server_events.clone(),
        });

    let (client_proto, client_state) = TrackingProtocol::new();
    let client_meta = MetaBuilder::new()
        .id(proto_id)
        .service_handle(move || ProtocolHandle::Callback(Box::new(client_proto)))
        .build();
    let mut client = ServiceBuilder::default()
        .insert_protocol(client_meta)
        .forever(true)
        .handshake_type(SecioKeyPair::secp256k1_generated().into())
        .build(());
    let client_control = client.control().to_owned();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let listen_addr = server
            .listen("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .await
            .unwrap();

        let server_task = tokio::spawn(async move { server.run().await });
        let client_task = tokio::spawn(async move { client.run().await });

        client_control
            .dial(listen_addr, TargetProtocol::Single(proto_id))
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while server_state.connected.load(Ordering::SeqCst) < 1
            || client_state.connected.load(Ordering::SeqCst) < 1
        {
            assert!(Instant::now() < deadline, "client failed to connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        client_control
            .filter_broadcast(TargetSession::All, proto_id, Bytes::from_static(b"bad"))
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let err_len = server_events.protocol_errors.lock().unwrap().len();
            let disc = server_state.disconnected.load(Ordering::SeqCst);
            if err_len >= 1 && disc >= 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected before_receive ProtocolError({error_kind:?}) and disconnect (errors={err_len}, disconnected={disc})"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        tokio::time::sleep(Duration::from_millis(50)).await;

        let errors = server_events.protocol_errors.lock().unwrap().clone();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].proto_id, proto_id);
        assert_eq!(errors[0].kind, error_kind);
        assert_eq!(server_state.received.load(Ordering::SeqCst), 0);
        assert_eq!(server_state.disconnected.load(Ordering::SeqCst), 1);

        server_task.abort();
        client_task.abort();
    });
}

#[test]
fn test_before_receive_error_delivered_with_default_keep_buffer_false() {
    run_before_receive_error_test(ErrorKind::InvalidData);
}

#[test]
fn test_before_receive_unexpected_eof_not_filtered_as_transport_disconnect() {
    run_before_receive_error_test(ErrorKind::UnexpectedEof);
}

#[test]
fn test_encode_unexpected_eof_delivered_on_substream() {
    let proto_id = ProtocolId::new(1);
    let client_events = RecordedServiceEvents::default();

    let (server_proto, server_state) = TrackingProtocol::new();
    let server_meta = MetaBuilder::new()
        .id(proto_id)
        .codec(|| Box::new(RawBytesCodec))
        .service_handle(move || ProtocolHandle::Callback(Box::new(server_proto)))
        .build();
    let mut server = ServiceBuilder::default()
        .insert_protocol(server_meta)
        .forever(true)
        .handshake_type(SecioKeyPair::secp256k1_generated().into())
        .build(());

    let (client_proto, client_state) = TrackingProtocol::new();
    let client_meta = MetaBuilder::new()
        .id(proto_id)
        .codec(|| {
            Box::new(FailOnEncodeCodec {
                inner: LengthDelimitedCodec::new(),
                trigger: b"boom",
                error_kind: ErrorKind::UnexpectedEof,
            })
        })
        .service_handle(move || ProtocolHandle::Callback(Box::new(client_proto)))
        .build();
    // Default `keep_buffer(false)` on client.
    let mut client = ServiceBuilder::default()
        .insert_protocol(client_meta)
        .forever(true)
        .handshake_type(SecioKeyPair::secp256k1_generated().into())
        .build(RecordingServiceHandle {
            events: client_events.clone(),
        });
    let client_control = client.control().to_owned();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let listen_addr = server
            .listen("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .await
            .unwrap();

        let server_task = tokio::spawn(async move { server.run().await });
        let client_task = tokio::spawn(async move { client.run().await });

        client_control
            .dial(listen_addr, TargetProtocol::Single(proto_id))
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while server_state.connected.load(Ordering::SeqCst) < 1
            || client_state.connected.load(Ordering::SeqCst) < 1
        {
            assert!(Instant::now() < deadline, "client failed to connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        client_control
            .filter_broadcast(TargetSession::All, proto_id, Bytes::from_static(b"boom"))
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let err_len = client_events.protocol_errors.lock().unwrap().len();
            let disc = client_state.disconnected.load(Ordering::SeqCst);
            let peer_disc = server_state.disconnected.load(Ordering::SeqCst);
            if err_len >= 1 && disc >= 1 && peer_disc >= 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected encode ProtocolError(UnexpectedEof) and disconnects (errors={err_len}, disconnected={disc}, peer_disconnected={peer_disc})"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let errors = client_events.protocol_errors.lock().unwrap().clone();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].proto_id, proto_id);
        assert_eq!(errors[0].kind, ErrorKind::UnexpectedEof);
        assert!(
            errors[0].is_custom_encode_error,
            "original inner encode error type must be preserved verbatim"
        );
        assert_eq!(server_state.received.load(Ordering::SeqCst), 0);

        server_task.abort();
        client_task.abort();
    });
}

#[cfg(feature = "unstable")]
#[test]
fn test_encode_unexpected_eof_delivered_on_substream_write_part() {
    use futures::StreamExt;
    use tentacle::{
        SubstreamReadPart, context::SessionContext, service::ServiceAsyncControl,
        traits::ProtocolSpawn,
    };

    struct SpawnTracker {
        connected: Arc<AtomicUsize>,
    }

    impl ProtocolSpawn for SpawnTracker {
        fn spawn(
            &self,
            _context: Arc<SessionContext>,
            _control: &ServiceAsyncControl,
            mut read_part: SubstreamReadPart,
        ) {
            self.connected.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move { while let Some(Ok(_)) = read_part.next().await {} });
        }
    }

    let proto_id = ProtocolId::new(1);
    let client_events = RecordedServiceEvents::default();

    let (server_proto, server_state) = TrackingProtocol::new();
    let server_meta = MetaBuilder::new()
        .id(proto_id)
        .codec(|| Box::new(RawBytesCodec))
        .service_handle(move || ProtocolHandle::Callback(Box::new(server_proto)))
        .build();
    let mut server = ServiceBuilder::default()
        .insert_protocol(server_meta)
        .forever(true)
        .handshake_type(SecioKeyPair::secp256k1_generated().into())
        .build(());

    let client_connected = Arc::new(AtomicUsize::new(0));
    let client_meta = MetaBuilder::new()
        .id(proto_id)
        .codec(|| {
            Box::new(FailOnEncodeCodec {
                inner: LengthDelimitedCodec::new(),
                trigger: b"boom",
                error_kind: ErrorKind::UnexpectedEof,
            })
        })
        .protocol_spawn(SpawnTracker {
            connected: Arc::clone(&client_connected),
        })
        .build();
    let mut client = ServiceBuilder::default()
        .insert_protocol(client_meta)
        .forever(true)
        .handshake_type(SecioKeyPair::secp256k1_generated().into())
        .build(RecordingServiceHandle {
            events: client_events.clone(),
        });
    let client_control = client.control().to_owned();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let listen_addr = server
            .listen("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .await
            .unwrap();

        let server_task = tokio::spawn(async move { server.run().await });
        let client_task = tokio::spawn(async move { client.run().await });

        client_control
            .dial(listen_addr, TargetProtocol::Single(proto_id))
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while server_state.connected.load(Ordering::SeqCst) < 1
            || client_connected.load(Ordering::SeqCst) < 1
            || !client_events.session_opened.load(Ordering::SeqCst)
        {
            assert!(Instant::now() < deadline, "client failed to connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        client_control
            .filter_broadcast(TargetSession::All, proto_id, Bytes::from_static(b"boom"))
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while client_events.protocol_errors.lock().unwrap().is_empty()
            || server_state.disconnected.load(Ordering::SeqCst) < 1
        {
            assert!(
                Instant::now() < deadline,
                "expected SubstreamWritePart encode ProtocolError(UnexpectedEof) and peer disconnect (errors={}, peer_disc={})",
                client_events.protocol_errors.lock().unwrap().len(),
                server_state.disconnected.load(Ordering::SeqCst)
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let errors = client_events.protocol_errors.lock().unwrap().clone();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].proto_id, proto_id);
        assert_eq!(errors[0].kind, ErrorKind::UnexpectedEof);
        assert!(
            errors[0].is_custom_encode_error,
            "original inner encode error type must be preserved verbatim"
        );
        assert_eq!(server_state.disconnected.load(Ordering::SeqCst), 1);
        assert_eq!(server_state.received.load(Ordering::SeqCst), 0);

        server_task.abort();
        client_task.abort();
    });
}

#[test]
fn test_custom_decode_eof_other_error_propagates() {
    let proto_1 = ProtocolId::new(1);
    let proto_2 = ProtocolId::new(2);
    let server_events = RecordedServiceEvents::default();
    let partial_seen = Arc::new(AtomicBool::new(false));
    let partial_seen_codec = Arc::clone(&partial_seen);

    let (server_p1, server_p1_state) = TrackingProtocol::new();
    let (server_p2, server_p2_state) = TrackingProtocol::new();
    let server_meta_1 = MetaBuilder::new()
        .id(proto_1)
        .codec(move || {
            Box::new(CustomEofErrorCodec {
                inner: length_delimited::Builder::new()
                    .max_frame_length(1024)
                    .new_codec(),
                partial_seen: Arc::clone(&partial_seen_codec),
            })
        })
        .service_handle(move || ProtocolHandle::Callback(Box::new(server_p1)))
        .build();
    let server_meta_2 = MetaBuilder::new()
        .id(proto_2)
        .service_handle(move || ProtocolHandle::Callback(Box::new(server_p2)))
        .build();
    let mut server = ServiceBuilder::default()
        .insert_protocol(server_meta_1)
        .insert_protocol(server_meta_2)
        .forever(true)
        .handshake_type(SecioKeyPair::secp256k1_generated().into())
        .build(RecordingServiceHandle {
            events: server_events.clone(),
        });

    let (client_p1, client_p1_state) = TrackingProtocol::new();
    let (client_p2, client_p2_state) = TrackingProtocol::new();
    let client_meta_1 = MetaBuilder::new()
        .id(proto_1)
        .codec(|| Box::new(RawBytesCodec))
        .service_handle(move || ProtocolHandle::Callback(Box::new(client_p1)))
        .build();
    let client_meta_2 = MetaBuilder::new()
        .id(proto_2)
        .service_handle(move || ProtocolHandle::Callback(Box::new(client_p2)))
        .build();
    let mut client = ServiceBuilder::default()
        .insert_protocol(client_meta_1)
        .insert_protocol(client_meta_2)
        .forever(true)
        .handshake_type(SecioKeyPair::secp256k1_generated().into())
        .build(());
    let client_control = client.control().to_owned();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let listen_addr = server
            .listen("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .await
            .unwrap();

        let server_task = tokio::spawn(async move { server.run().await });
        let client_task = tokio::spawn(async move { client.run().await });

        client_control
            .dial(listen_addr, TargetProtocol::All)
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while server_p1_state.connected.load(Ordering::SeqCst) < 1
            || server_p2_state.connected.load(Ordering::SeqCst) < 1
            || client_p1_state.connected.load(Ordering::SeqCst) < 1
            || client_p2_state.connected.load(Ordering::SeqCst) < 1
            || client_p1_state.session_id.lock().unwrap().is_none()
        {
            assert!(Instant::now() < deadline, "client failed to connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let session_id = client_p1_state.session_id.lock().unwrap().unwrap();

        // Send partial frame bytes and wait until the server decoder has buffered them.
        client_control
            .send_message_to(
                session_id,
                proto_1,
                Bytes::from_static(&[0, 0, 1, 244, 1, 2, 3, 4]),
            )
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !partial_seen.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < deadline,
                "server decoder did not buffer partial frame bytes"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Close proto_1 so `CustomEofErrorCodec::decode_eof` runs with remaining bytes.
        client_control
            .close_protocol(session_id, proto_1)
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let err_len = server_events.protocol_errors.lock().unwrap().len();
            let disc = server_p1_state.disconnected.load(Ordering::SeqCst);
            if err_len >= 1 && disc >= 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected custom decode_eof ErrorKind::Other ProtocolError (errors={err_len}, disconnected={disc})"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let errors = server_events.protocol_errors.lock().unwrap().clone();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].proto_id, proto_1);
        assert_eq!(errors[0].kind, ErrorKind::Other);

        server_task.abort();
        client_task.abort();
    });
}

#[test]
fn test_mid_frame_eof_does_not_emit_protocol_error() {
    let proto_1 = ProtocolId::new(1);
    let proto_2 = ProtocolId::new(2);
    let server_events = RecordedServiceEvents::default();
    let partial_seen = Arc::new(AtomicBool::new(false));
    let partial_seen_codec = Arc::clone(&partial_seen);

    let (server_p1, server_p1_state) = TrackingProtocol::new();
    let (server_p2, server_p2_state) = TrackingProtocol::new();
    let server_meta_1 = MetaBuilder::new()
        .id(proto_1)
        .codec(move || {
            Box::new(ObservingCodec {
                inner: length_delimited::Builder::new()
                    .max_frame_length(1024)
                    .new_codec(),
                partial_seen: Arc::clone(&partial_seen_codec),
            })
        })
        .service_handle(move || ProtocolHandle::Callback(Box::new(server_p1)))
        .build();
    let server_meta_2 = MetaBuilder::new()
        .id(proto_2)
        .service_handle(move || ProtocolHandle::Callback(Box::new(server_p2)))
        .build();
    let mut server = ServiceBuilder::default()
        .insert_protocol(server_meta_1)
        .insert_protocol(server_meta_2)
        .forever(true)
        .handshake_type(SecioKeyPair::secp256k1_generated().into())
        .build(RecordingServiceHandle {
            events: server_events.clone(),
        });

    let (client_p1, client_p1_state) = TrackingProtocol::new();
    let (client_p2, client_p2_state) = TrackingProtocol::new();
    let client_meta_1 = MetaBuilder::new()
        .id(proto_1)
        .codec(|| Box::new(RawBytesCodec))
        .service_handle(move || ProtocolHandle::Callback(Box::new(client_p1)))
        .build();
    let client_meta_2 = MetaBuilder::new()
        .id(proto_2)
        .service_handle(move || ProtocolHandle::Callback(Box::new(client_p2)))
        .build();
    let mut client = ServiceBuilder::default()
        .insert_protocol(client_meta_1)
        .insert_protocol(client_meta_2)
        .forever(true)
        .handshake_type(SecioKeyPair::secp256k1_generated().into())
        .build(());
    let client_control = client.control().to_owned();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let listen_addr = server
            .listen("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .await
            .unwrap();

        let server_task = tokio::spawn(async move { server.run().await });
        let client_task = tokio::spawn(async move { client.run().await });

        client_control
            .dial(listen_addr, TargetProtocol::All)
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while server_p1_state.connected.load(Ordering::SeqCst) < 1
            || server_p2_state.connected.load(Ordering::SeqCst) < 1
            || client_p1_state.connected.load(Ordering::SeqCst) < 1
            || client_p2_state.connected.load(Ordering::SeqCst) < 1
            || client_p1_state.session_id.lock().unwrap().is_none()
        {
            assert!(Instant::now() < deadline, "client failed to connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let session_id = client_p1_state.session_id.lock().unwrap().unwrap();

        // 1. Send a complete valid raw length-delimited frame on proto_1.
        client_control
            .send_message_to(
                session_id,
                proto_1,
                Bytes::from_static(&[0, 0, 0, 2, b'o', b'k']),
            )
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while server_p1_state.received.load(Ordering::SeqCst) < 1 {
            assert!(Instant::now() < deadline, "server missed valid frame");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Reset `partial_seen` after the first valid frame in case TCP split it across reads.
        partial_seen.store(false, Ordering::SeqCst);

        // 2. Send a truncated frame (declared length 500, only 4 payload bytes), wait until
        // the server decoder has buffered the partial bytes, then close proto_1.
        client_control
            .send_message_to(
                session_id,
                proto_1,
                Bytes::from_static(&[0, 0, 1, 244, 1, 2, 3, 4]),
            )
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !partial_seen.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < deadline,
                "server decoder did not buffer truncated frame bytes"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        client_control
            .close_protocol(session_id, proto_1)
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while server_p1_state.disconnected.load(Ordering::SeqCst) < 1 {
            assert!(
                Instant::now() < deadline,
                "server proto_1 did not disconnect on mid-frame EOF"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // 3. Reopen proto_1 (retrying until Session finishes processing the prior
        // `ProtocolEvent::Close`) and wait for both sides to reconnect (confirming
        // `Session` processed `ProtocolEvent::Close` and any preceding `ProtocolEvent::Error`),
        // then disconnect the session and wait for `ServiceEvent::SessionClose` on
        // `RecordingServiceHandle` (which drains the same FIFO `handle_sender`).
        let deadline = Instant::now() + Duration::from_secs(5);
        while server_p1_state.connected.load(Ordering::SeqCst) < 2
            || client_p1_state.connected.load(Ordering::SeqCst) < 2
        {
            assert!(
                Instant::now() < deadline,
                "proto_1 failed to reopen after mid-frame EOF"
            );
            client_control
                .open_protocol(session_id, proto_1)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        client_control.disconnect(session_id).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !server_events.session_closed.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < deadline,
                "server ServiceHandle did not observe SessionClose"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        assert!(
            server_events.protocol_errors.lock().unwrap().is_empty(),
            "mid-frame EOF must not emit ServiceError::ProtocolError: {:?}",
            *server_events.protocol_errors.lock().unwrap()
        );
        assert_eq!(server_p1_state.received.load(Ordering::SeqCst), 1);

        server_task.abort();
        client_task.abort();
    });
}
