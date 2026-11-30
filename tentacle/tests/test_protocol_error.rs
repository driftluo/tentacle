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
    service::{ProtocolHandle, ServiceError, TargetProtocol, TargetSession},
    traits::{ServiceHandle, ServiceProtocol},
};
use tokio_util::codec::{Decoder, Encoder, length_delimited};

struct RecordingServiceHandle {
    protocol_errors: Arc<Mutex<Vec<(SessionId, ProtocolId, ErrorKind)>>>,
}

#[async_trait]
impl ServiceHandle for RecordingServiceHandle {
    async fn handle_error(&mut self, _control: &mut ServiceContext, error: ServiceError) {
        if let ServiceError::ProtocolError {
            id,
            proto_id,
            error,
        } = error
        {
            self.protocol_errors
                .lock()
                .unwrap()
                .push((id, proto_id, error.kind()));
        }
    }
}

#[derive(Clone, Default)]
struct TrackingState {
    connected: Arc<AtomicBool>,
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
        self.state.connected.store(true, Ordering::SeqCst);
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

fn run_protocol_error_delivery_test(secio: bool) {
    let proto_id = ProtocolId::new(1);
    let server_errors = Arc::new(Mutex::new(Vec::new()));
    let (server_proto, server_state) = TrackingProtocol::new();
    let server_connected = server_state.connected;
    let server_disconnected = server_state.disconnected;
    let server_received = server_state.received;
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
                protocol_errors: Arc::clone(&server_errors),
            })
    } else {
        server_builder.build(RecordingServiceHandle {
            protocol_errors: Arc::clone(&server_errors),
        })
    };

    let (client_proto, client_state) = TrackingProtocol::new();
    let client_connected = client_state.connected;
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
        while !server_connected.load(Ordering::SeqCst) || !client_connected.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "client failed to connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // 1. Valid frame is delivered normally.
        client_control
            .filter_broadcast(TargetSession::All, proto_id, Bytes::from_static(b"ok"))
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while server_received.load(Ordering::SeqCst) < 1 {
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
            let err_len = server_errors.lock().unwrap().len();
            let disc = server_disconnected.load(Ordering::SeqCst);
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

        let errors = server_errors.lock().unwrap().clone();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].1, proto_id);
        assert_eq!(errors[0].2, ErrorKind::InvalidData);
        assert_eq!(server_received.load(Ordering::SeqCst), 1);
        assert_eq!(
            server_disconnected.load(Ordering::SeqCst),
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

#[test]
fn test_before_receive_error_delivered_with_default_keep_buffer_false() {
    let proto_id = ProtocolId::new(1);
    let server_errors = Arc::new(Mutex::new(Vec::new()));
    let (server_proto, server_state) = TrackingProtocol::new();
    let server_connected = server_state.connected;
    let server_disconnected = server_state.disconnected;
    let server_received = server_state.received;
    let server_meta = MetaBuilder::new()
        .id(proto_id)
        .before_receive(|| {
            Some(Box::new(|data: BytesMut| {
                if data.as_ref() == b"bad" {
                    Err(io::Error::new(ErrorKind::InvalidData, "bad payload"))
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
            protocol_errors: Arc::clone(&server_errors),
        });

    let (client_proto, client_state) = TrackingProtocol::new();
    let client_connected = client_state.connected;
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
        while !server_connected.load(Ordering::SeqCst) || !client_connected.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "client failed to connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        client_control
            .filter_broadcast(TargetSession::All, proto_id, Bytes::from_static(b"bad"))
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let err_len = server_errors.lock().unwrap().len();
            let disc = server_disconnected.load(Ordering::SeqCst);
            if err_len >= 1 && disc >= 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected before_receive ProtocolError and disconnect (errors={err_len}, disconnected={disc})"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        tokio::time::sleep(Duration::from_millis(50)).await;

        let errors = server_errors.lock().unwrap().clone();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].1, proto_id);
        assert_eq!(errors[0].2, ErrorKind::InvalidData);
        assert_eq!(server_received.load(Ordering::SeqCst), 0);
        assert_eq!(server_disconnected.load(Ordering::SeqCst), 1);

        server_task.abort();
        client_task.abort();
    });
}

#[test]
fn test_mid_frame_eof_does_not_emit_protocol_error() {
    let proto_1 = ProtocolId::new(1);
    let proto_2 = ProtocolId::new(2);
    let server_errors = Arc::new(Mutex::new(Vec::new()));

    let (server_p1, server_p1_state) = TrackingProtocol::new();
    let server_p1_connected = server_p1_state.connected;
    let server_p1_disconnected = server_p1_state.disconnected;
    let server_p1_received = server_p1_state.received;
    let (server_p2, server_p2_state) = TrackingProtocol::new();
    let server_p2_connected = server_p2_state.connected;
    let server_p2_received = server_p2_state.received;
    let server_meta_1 = MetaBuilder::new()
        .id(proto_1)
        .codec(|| {
            Box::new(
                length_delimited::Builder::new()
                    .max_frame_length(1024)
                    .new_codec(),
            )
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
            protocol_errors: Arc::clone(&server_errors),
        });

    let (client_p1, client_p1_state) = TrackingProtocol::new();
    let client_p1_connected = client_p1_state.connected;
    let client_session_id = client_p1_state.session_id;
    let (client_p2, client_p2_state) = TrackingProtocol::new();
    let client_p2_connected = client_p2_state.connected;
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
        while !server_p1_connected.load(Ordering::SeqCst)
            || !server_p2_connected.load(Ordering::SeqCst)
            || !client_p1_connected.load(Ordering::SeqCst)
            || !client_p2_connected.load(Ordering::SeqCst)
            || client_session_id.lock().unwrap().is_none()
        {
            assert!(Instant::now() < deadline, "client failed to connect");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let session_id = client_session_id.lock().unwrap().unwrap();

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
        while server_p1_received.load(Ordering::SeqCst) < 1 {
            assert!(Instant::now() < deadline, "server missed valid frame");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // 2. Send a truncated frame (declared length 500, only 4 payload bytes) and close proto_1.
        client_control
            .send_message_to(
                session_id,
                proto_1,
                Bytes::from_static(&[0, 0, 1, 244, 1, 2, 3, 4]),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        client_control
            .close_protocol(session_id, proto_1)
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while server_p1_disconnected.load(Ordering::SeqCst) < 1 {
            assert!(
                Instant::now() < deadline,
                "server proto_1 did not disconnect on mid-frame EOF"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // 3. Exchange a message on sibling proto_2 so the service event loop has drained.
        client_control
            .send_message_to(session_id, proto_2, Bytes::from_static(b"alive"))
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while server_p2_received.load(Ordering::SeqCst) < 1 {
            assert!(
                Instant::now() < deadline,
                "server missed sibling protocol message after mid-frame EOF"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        assert!(
            server_errors.lock().unwrap().is_empty(),
            "mid-frame EOF must not emit ServiceError::ProtocolError: {:?}",
            *server_errors.lock().unwrap()
        );
        assert_eq!(server_p1_disconnected.load(Ordering::SeqCst), 1);
        assert_eq!(server_p1_received.load(Ordering::SeqCst), 1);

        server_task.abort();
        client_task.abort();
    });
}
