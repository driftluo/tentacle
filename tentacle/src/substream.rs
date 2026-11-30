use futures::{
    SinkExt, StreamExt, channel::mpsc, prelude::*, stream::SplitSink, stream::SplitStream,
    stream::iter,
};
use log::debug;
use std::{
    collections::VecDeque,
    io::{self, ErrorKind},
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::codec::{
    Decoder, Encoder, Framed, FramedParts, length_delimited::LengthDelimitedCodec,
};

use crate::{
    ProtocolId, StreamId,
    buffer::{Buffer, SendResult},
    builder::BeforeReceive,
    channel::{mpsc as priority_mpsc, mpsc::Priority},
    context::SessionContext,
    protocol_handle_stream::{ServiceProtocolEvent, SessionProtocolEvent},
    service::config::SessionConfig,
    traits::Codec,
};

#[derive(Debug)]
pub(crate) enum SubstreamInner {
    Yamux(yamux::StreamHandle),
    #[cfg(feature = "quic")]
    Quic(crate::quic::stream::QuicBiStream),
}

impl AsyncRead for SubstreamInner {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Yamux(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "quic")]
            Self::Quic(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for SubstreamInner {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Yamux(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "quic")]
            Self::Quic(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Yamux(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "quic")]
            Self::Quic(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Yamux(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "quic")]
            Self::Quic(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Event generated/received by the protocol stream
#[derive(Debug)]
pub(crate) enum ProtocolEvent {
    /// The protocol is normally open
    Open {
        /// Protocol name
        proto_name: String,
        /// Framed substream handle for the negotiated protocol
        substream: Box<Framed<SubstreamInner, LengthDelimitedCodec>>,
        /// Protocol version
        version: String,
    },
    /// The protocol close
    Close {
        /// Stream id
        id: StreamId,
        /// Protocol id
        proto_id: ProtocolId,
    },
    /// Protocol data outbound and inbound
    Message {
        /// Data
        data: bytes::Bytes,
    },
    SelectError {
        proto_name: Option<String>,
    },
    /// Codec error
    Error {
        /// Protocol id
        proto_id: ProtocolId,
        /// Codec error
        error: std::io::Error,
    },
    TimeoutCheck,
}

/// Applies backpressure at the substream event-recv path.
///
/// The substream can only push a frame into the underlying yamux stream when
/// `poll_ready` reports `Ready`; otherwise the frame is buffered locally in
/// either `write_buf` (normal priority) or `high_write_buf` (high priority).
/// Without this guard, a peer that stops reading its yamux window can force
/// unbounded local buffering when the application keeps calling one of the
/// `quick_send_message` / `send_message` APIs.
///
/// Historically only `write_buf.len()` was checked here, which allowed
/// high-priority traffic (`quick_send_message`, `quick_filter_broadcast`) to
/// grow `high_write_buf` past `send_event_size` while `write_buf` stayed
/// empty. Both queues must be gated for the reverse-pressure signal that
/// eventually reaches `Session::distribute_to_substream` and lets the
/// per-session byte limit (`send_buffer_size`) fire on `pending_data_size`.
#[inline]
fn write_buf_over_threshold(
    write_buf_len: usize,
    high_write_buf_len: usize,
    send_event_size: usize,
) -> bool {
    write_buf_len > send_event_size || high_write_buf_len > send_event_size
}

/// Internal wrapper attached to `io::Error` produced by `Encoder::encode`.
///
/// `futures::stream::SplitSink` (used by `SubstreamWritePart`) buffers the item
/// in `start_send` and defers calling the inner `Framed::start_send` /
/// `Encoder::encode` until `poll_ready` or `poll_flush`. Tagging encode errors
/// at the codec boundary lets both `Substream` and `SubstreamWritePart` tell
/// local encoding failures apart from transport I/O errors without losing the
/// original `io::Error`.
#[derive(Debug)]
struct EncodeError(io::Error);

impl std::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for EncodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

fn tag_encode_error(err: io::Error) -> io::Error {
    io::Error::new(err.kind(), EncodeError(err))
}

fn encode_and_tag<U: Codec>(
    codec: &mut U,
    item: bytes::Bytes,
    dst: &mut bytes::BytesMut,
) -> Result<(), io::Error> {
    let original_len = dst.len();
    codec.encode(item, dst).map_err(|err| {
        dst.truncate(original_len);
        tag_encode_error(err)
    })
}

fn take_encode_error(err: io::Error) -> Result<io::Error, io::Error> {
    if err.get_ref().is_some_and(|e| e.is::<EncodeError>()) {
        let inner = err
            .into_inner()
            .and_then(|e| e.downcast::<EncodeError>().ok())
            .expect("EncodeError type checked above");
        Ok(inner.0)
    } else {
        Err(err)
    }
}

#[inline]
fn is_ignorable_close_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::NotConnected
            | ErrorKind::UnexpectedEof
    )
}

/// Codec wrapper for `ProtocolSpawn` streams (`SubstreamWritePart` + `SubstreamReadPart`)
/// that tags `Encoder::encode` failures with `EncodeError` while forwarding
/// `Decoder::decode` and `Decoder::decode_eof` verbatim.
pub(crate) struct EncodeTagCodec<U>(pub(crate) U);

impl<U: Codec> Decoder for EncodeTagCodec<U> {
    type Item = bytes::BytesMut;
    type Error = io::Error;

    fn decode(&mut self, src: &mut bytes::BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        self.0.decode(src)
    }

    fn decode_eof(&mut self, buf: &mut bytes::BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        self.0.decode_eof(buf)
    }
}

impl<U: Codec> Encoder<bytes::Bytes> for EncodeTagCodec<U> {
    type Error = io::Error;

    fn encode(&mut self, item: bytes::Bytes, dst: &mut bytes::BytesMut) -> Result<(), Self::Error> {
        encode_and_tag(&mut self.0, item, dst)
    }
}

/// Wraps a protocol codec so `tokio_util::codec::Decoder`'s default truncated-EOF
/// error (`ErrorKind::Other("bytes remaining on stream")` with unconsumed bytes
/// remaining) maps to `ErrorKind::UnexpectedEof` and is filtered alongside normal
/// disconnect errors, while genuine decode errors (e.g. `ErrorKind::InvalidData`),
/// custom `decode_eof` `ErrorKind::Other` errors, and local `Encoder::encode`
/// errors still propagate verbatim.
pub(crate) struct SubstreamCodec<U>(U);

impl<U: Codec> Decoder for SubstreamCodec<U> {
    type Item = bytes::BytesMut;
    type Error = io::Error;

    fn decode(&mut self, src: &mut bytes::BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        self.0.decode(src)
    }

    fn decode_eof(&mut self, buf: &mut bytes::BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        match self.0.decode_eof(buf) {
            Err(err)
                if err.kind() == ErrorKind::Other
                    && !buf.is_empty()
                    && err
                        .get_ref()
                        .is_some_and(|e| e.to_string() == "bytes remaining on stream") =>
            {
                Err(io::Error::new(ErrorKind::UnexpectedEof, err))
            }
            other => other,
        }
    }
}

impl<U: Codec> Encoder<bytes::Bytes> for SubstreamCodec<U> {
    type Error = io::Error;

    fn encode(&mut self, item: bytes::Bytes, dst: &mut bytes::BytesMut) -> Result<(), Self::Error> {
        encode_and_tag(&mut self.0, item, dst)
    }
}

/// Each custom protocol in a session corresponds to a sub stream
/// Can be seen as the route of each protocol
pub(crate) struct Substream<U> {
    substream: Framed<SubstreamInner, U>,
    id: StreamId,
    proto_id: ProtocolId,

    context: Arc<SessionContext>,

    config: SessionConfig,
    /// The buffer will be prioritized for send to underlying network
    high_write_buf: VecDeque<bytes::Bytes>,
    // The buffer which will send to underlying network
    write_buf: VecDeque<bytes::Bytes>,
    dead: bool,
    keep_buffer: bool,
    pending_error: Option<io::Error>,

    /// Send event to session
    event_sender: Buffer<ProtocolEvent>,
    /// Receive events from session
    event_receiver: priority_mpsc::Receiver<ProtocolEvent>,

    service_proto_sender: Option<Buffer<ServiceProtocolEvent>>,
    session_proto_sender: Option<Buffer<SessionProtocolEvent>>,
    before_receive: Option<BeforeReceive>,
}

impl<U> Substream<U>
where
    U: Codec + Unpin,
{
    pub fn proto_open(&mut self, version: String) {
        if let Some(ref mut buffer) = self.service_proto_sender {
            buffer.push(ServiceProtocolEvent::Connected {
                session: self.context.clone(),
                version: version.clone(),
            })
        }

        if let Some(ref mut buffer) = self.session_proto_sender {
            buffer.push(SessionProtocolEvent::Opened { version })
        }
    }

    fn push_front(&mut self, priority: Priority, frame: bytes::Bytes) {
        if priority.is_high() {
            self.high_write_buf.push_front(frame);
        } else {
            self.write_buf.push_front(frame);
        }
    }

    fn push_back(&mut self, priority: Priority, frame: bytes::Bytes) {
        if priority.is_high() {
            self.high_write_buf.push_back(frame);
        } else {
            self.write_buf.push_back(frame);
        }
    }

    /// Sink `start_send` Ready -> data send to buffer
    /// Sink `start_send` NotReady -> buffer full need poll complete
    #[inline]
    fn send_inner(
        &mut self,
        cx: &mut Context,
        frame: bytes::Bytes,
        priority: Priority,
    ) -> Result<bool, io::Error> {
        let data_size = frame.len();
        let mut sink = Pin::new(&mut self.substream);

        match sink.as_mut().poll_ready(cx)? {
            Poll::Ready(()) => {
                sink.as_mut().start_send(frame)?;
                self.context.decr_pending_data_size(data_size);
                Ok(false)
            }
            Poll::Pending => {
                self.push_front(priority, frame);
                self.poll_complete(cx)?;
                Ok(true)
            }
        }
    }

    /// Send data to the lower `yamux` sub stream
    fn send_data(&mut self, cx: &mut Context) -> Result<(), io::Error> {
        while let Some(frame) = self.high_write_buf.pop_front() {
            if self.send_inner(cx, frame, Priority::High)? {
                return Ok(());
            }
        }

        while let Some(frame) = self.write_buf.pop_front() {
            if self.send_inner(cx, frame, Priority::Normal)? {
                return Ok(());
            }
        }

        self.poll_complete(cx)?;

        Ok(())
    }

    /// https://docs.rs/tokio/0.1.19/tokio/prelude/trait.Sink.html
    /// Must use poll complete to ensure data send to lower-level
    ///
    /// Sink `poll_complete` Ready -> no buffer remain, flush all
    /// Sink `poll_complete` NotReady -> there is more work left to do, may wake up next poll
    fn poll_complete(&mut self, cx: &mut Context) -> Result<bool, io::Error> {
        match Pin::new(&mut self.substream).poll_flush(cx) {
            Poll::Pending => Ok(true),
            Poll::Ready(res) => res.map(|_| false),
        }
    }

    /// Close protocol sub stream
    fn close_proto_stream(&mut self, cx: &mut Context) {
        self.event_receiver.close();
        if let Poll::Ready(Err(e)) = Pin::new(self.substream.get_mut()).poll_shutdown(cx) {
            log::trace!("sub stream poll shutdown err {}", e)
        }

        if !self.keep_buffer {
            self.event_sender.clear()
        }
        if let Some(error) = self.pending_error.take() {
            self.event_sender.push(ProtocolEvent::Error {
                proto_id: self.proto_id,
                error,
            });
        }

        if let Some(ref mut service_proto_sender) = self.service_proto_sender {
            let (mut sender, mut events) = service_proto_sender.take();
            events.push_back(ServiceProtocolEvent::Disconnected {
                id: self.context.id,
            });
            crate::runtime::spawn(async move {
                let mut iter = iter(events).map(Ok);
                if let Err(e) = sender.send_all(&mut iter).await {
                    debug!("stream close event send to proto handle error: {:?}", e)
                }
            });
        }

        if let Some(ref mut session_proto_sender) = self.session_proto_sender {
            let (mut sender, mut events) = session_proto_sender.take();
            events.push_back(SessionProtocolEvent::Closed);
            if self.context.closed.load(Ordering::SeqCst) {
                events.push_back(SessionProtocolEvent::Disconnected);
            }
            crate::runtime::spawn(async move {
                let mut iter = iter(events).map(Ok);
                if let Err(e) = sender.send_all(&mut iter).await {
                    debug!("stream close event send to proto handle error: {:?}", e)
                }
            });
        }

        if !self.context.closed.load(Ordering::SeqCst) {
            let (mut sender, mut events) = self.event_sender.take();
            events.push_back(ProtocolEvent::Close {
                id: self.id,
                proto_id: self.proto_id,
            });
            crate::runtime::spawn(async move {
                let mut iter = iter(events).map(Ok);
                if let Err(e) = sender.send_all(&mut iter).await {
                    debug!("stream close event send to session error: {:?}", e)
                }
            });
        } else {
            self.output(cx);
        }
    }

    /// Record a stream error so `close_proto_stream` emits `ProtocolEvent::Error`
    /// (unless it is a benign transport disconnect error) before `ProtocolEvent::Close`.
    /// Tagged `EncodeError` values are unwrapped and always preserved verbatim.
    fn record_error(&mut self, error: io::Error) {
        match take_encode_error(error) {
            Ok(encode_err) => self.record_fatal_error(encode_err),
            Err(io_err) => {
                self.dead = true;
                if !is_ignorable_close_error(&io_err) && self.pending_error.is_none() {
                    self.pending_error = Some(io_err);
                }
            }
        }
    }

    /// Record a local codec or hook error verbatim without transport-disconnect filtering.
    fn record_fatal_error(&mut self, error: io::Error) {
        self.dead = true;
        if self.pending_error.is_none() {
            self.pending_error = Some(error);
        }
    }

    /// Handling commands send by session
    fn handle_proto_event(&mut self, cx: &mut Context, event: ProtocolEvent, priority: Priority) {
        match event {
            ProtocolEvent::Message { data } => {
                self.push_back(priority, data);

                if let Err(err) = self.send_data(cx) {
                    // Whether it is a read send error or a flush error,
                    // the most essential problem is that there is a problem with the external network.
                    // Close the protocol stream directly.
                    debug!(
                        "protocol [{}] close because of extern network",
                        self.proto_id
                    );
                    self.record_error(err);
                }
            }
            ProtocolEvent::Close { .. } => {
                self.write_buf.clear();
                self.dead = true;
            }
            _ => (),
        }
    }

    fn distribute_to_user_level(&mut self, cx: &mut Context) {
        if let Some(ref mut buffer) = self.service_proto_sender {
            match buffer.try_send(cx) {
                SendResult::Disconnect => self.dead = true,
                SendResult::Pending => debug!("service proto [{}] handle is full", self.proto_id),
                SendResult::Ok => (),
            }
        }

        if let Some(ref mut buffer) = self.session_proto_sender {
            match buffer.try_send(cx) {
                SendResult::Disconnect => self.dead = true,
                SendResult::Pending => debug!("session proto [{}] handle is full", self.proto_id),
                SendResult::Ok => (),
            }
        }
        if self.dead {
            self.output(cx);
        }
    }

    #[inline]
    fn output(&mut self, cx: &mut Context) {
        if let SendResult::Disconnect = self.event_sender.try_send(cx) {
            debug!("proto send to session error: disconnect, may be kill by remote");
            self.dead = true;
        }
    }

    fn recv_event(&mut self, cx: &mut Context) -> Poll<Option<()>> {
        if self.dead {
            return Poll::Ready(None);
        }

        if write_buf_over_threshold(
            self.write_buf.len(),
            self.high_write_buf.len(),
            self.config.send_event_size(),
        ) {
            return Poll::Pending;
        }

        match Pin::new(&mut self.event_receiver).as_mut().poll_next(cx) {
            Poll::Ready(Some((priority, event))) => {
                self.handle_proto_event(cx, event, priority);
                Poll::Ready(Some(()))
            }
            Poll::Ready(None) => {
                // Must be session close
                self.dead = true;
                if let Poll::Ready(Err(e)) = Pin::new(self.substream.get_mut()).poll_shutdown(cx) {
                    log::trace!("sub stream poll shutdown err {}", e)
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn recv_frame(&mut self, cx: &mut Context) -> Poll<Option<()>> {
        if self.dead {
            return Poll::Ready(None);
        }

        if self
            .service_proto_sender
            .as_ref()
            .map(Buffer::len)
            .unwrap_or_default()
            > self.config.recv_event_size()
            || self
                .session_proto_sender
                .as_ref()
                .map(Buffer::len)
                .unwrap_or_default()
                > self.config.recv_event_size()
        {
            return Poll::Pending;
        }

        match Pin::new(&mut self.substream).as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(data))) => {
                let data = match self.before_receive {
                    Some(ref function) => match function(data) {
                        Ok(data) => data,
                        Err(err) => {
                            self.record_fatal_error(err);
                            return Poll::Ready(None);
                        }
                    },
                    None => data.freeze(),
                };

                if let Some(ref mut buffer) = self.session_proto_sender {
                    buffer.push(SessionProtocolEvent::Received { data: data.clone() })
                }

                if let Some(ref mut buffer) = self.service_proto_sender {
                    buffer.push(ServiceProtocolEvent::Received {
                        id: self.context.id,
                        data,
                    })
                }

                self.distribute_to_user_level(cx);

                Poll::Ready(Some(()))
            }
            Poll::Ready(None) => {
                debug!("protocol [{}] close", self.proto_id);
                self.dead = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Err(err))) => {
                debug!("sub stream codec error: {:?}", err);
                self.record_error(err);
                Poll::Ready(None)
            }
        }
    }

    #[inline]
    fn flush(&mut self, cx: &mut Context) -> Result<(), io::Error> {
        self.poll_complete(cx)?;
        if !self
            .service_proto_sender
            .as_ref()
            .map(|buffer| buffer.is_empty())
            .unwrap_or(true)
            || !self
                .session_proto_sender
                .as_ref()
                .map(|buffer| buffer.is_empty())
                .unwrap_or(true)
        {
            self.distribute_to_user_level(cx);
        }

        if !self.event_sender.is_empty()
            || !self.write_buf.is_empty()
            || !self.high_write_buf.is_empty()
        {
            self.output(cx);

            self.send_data(cx)
        } else {
            Ok(())
        }
    }
}

impl<U> Stream for Substream<U>
where
    U: Codec + Unpin,
{
    type Item = ();

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
        // double check here
        if self.dead || self.context.closed.load(Ordering::SeqCst) {
            debug!(
                "Substream({}) finished, self.dead || self.context.closed.load(Ordering::SeqCst), head",
                self.id
            );
            self.close_proto_stream(cx);
            return Poll::Ready(None);
        }

        if let Err(err) = self.flush(cx) {
            debug!(
                "Substream({}) finished with flush error: {:?}",
                self.id, err
            );
            self.record_error(err);
            self.close_proto_stream(cx);
            return Poll::Ready(None);
        }

        debug!(
            "Substream({}) write buf: {}, read buf: {}",
            self.id,
            self.write_buf.len(),
            self.event_sender.len()
        );

        futures::ready!(crate::runtime::poll_proceed(cx));

        let mut is_pending = self.recv_frame(cx).is_pending();

        is_pending &= self.recv_event(cx).is_pending();

        if self.dead || self.context.closed.load(Ordering::SeqCst) {
            self.close_proto_stream(cx);
            return Poll::Ready(None);
        }

        if is_pending {
            Poll::Pending
        } else {
            Poll::Ready(Some(()))
        }
    }
}

pub(crate) struct SubstreamBuilder {
    id: StreamId,
    proto_id: ProtocolId,
    keep_buffer: bool,
    config: SessionConfig,

    context: Arc<SessionContext>,

    service_proto_sender: Option<Buffer<ServiceProtocolEvent>>,
    session_proto_sender: Option<Buffer<SessionProtocolEvent>>,
    before_receive: Option<BeforeReceive>,

    /// Send event to session
    event_sender: mpsc::Sender<ProtocolEvent>,
    /// Receive events from session
    event_receiver: priority_mpsc::Receiver<ProtocolEvent>,
}

impl SubstreamBuilder {
    pub fn new(
        event_sender: mpsc::Sender<ProtocolEvent>,
        event_receiver: priority_mpsc::Receiver<ProtocolEvent>,
        context: Arc<SessionContext>,
    ) -> Self {
        SubstreamBuilder {
            service_proto_sender: None,
            session_proto_sender: None,
            before_receive: None,
            event_receiver,
            event_sender,
            context,
            id: 0,
            proto_id: 0.into(),
            keep_buffer: false,
            config: SessionConfig::default(),
        }
    }

    pub fn stream_id(mut self, id: StreamId) -> Self {
        self.id = id;
        self
    }

    pub fn proto_id(mut self, id: ProtocolId) -> Self {
        self.proto_id = id;
        self
    }

    pub fn config(mut self, config: SessionConfig) -> Self {
        self.config = config;
        self
    }

    pub fn keep_buffer(mut self, keep: bool) -> Self {
        self.keep_buffer = keep;
        self
    }

    pub fn service_proto_sender(mut self, sender: Option<Buffer<ServiceProtocolEvent>>) -> Self {
        self.service_proto_sender = sender;
        self
    }

    pub fn session_proto_sender(mut self, sender: Option<Buffer<SessionProtocolEvent>>) -> Self {
        self.session_proto_sender = sender;
        self
    }

    pub fn before_receive(mut self, f: Option<BeforeReceive>) -> Self {
        self.before_receive = f;
        self
    }

    pub fn build<U>(self, substream: Framed<SubstreamInner, U>) -> Substream<SubstreamCodec<U>>
    where
        U: Codec,
    {
        let raw_part = substream.into_parts();
        let mut part = FramedParts::new(raw_part.io, SubstreamCodec(raw_part.codec));
        part.read_buf = raw_part.read_buf;
        part.write_buf = raw_part.write_buf;
        let substream = Framed::from_parts(part);

        Substream {
            substream,
            id: self.id,
            proto_id: self.proto_id,
            config: self.config,
            context: self.context,

            high_write_buf: VecDeque::new(),

            write_buf: VecDeque::new(),
            dead: false,
            keep_buffer: self.keep_buffer,
            pending_error: None,

            event_sender: Buffer::new(self.event_sender),
            event_receiver: self.event_receiver,

            service_proto_sender: self.service_proto_sender,
            session_proto_sender: self.session_proto_sender,
            before_receive: self.before_receive,
        }
    }
}

/* Code organization under read-write separation */

pub(crate) struct SubstreamWritePart<U> {
    substream: SplitSink<Framed<SubstreamInner, U>, bytes::Bytes>,
    id: StreamId,
    proto_id: ProtocolId,

    dead: bool,
    error_recorded: bool,
    config: SessionConfig,

    /// The buffer will be prioritized for send to underlying network
    high_write_buf: VecDeque<bytes::Bytes>,
    // The buffer which will send to underlying network
    write_buf: VecDeque<bytes::Bytes>,

    /// Send event to session
    event_sender: Buffer<ProtocolEvent>,
    /// Receive events from session
    event_receiver: priority_mpsc::Receiver<ProtocolEvent>,

    context: Arc<SessionContext>,
}

impl<U> SubstreamWritePart<U>
where
    U: Codec + Unpin,
{
    fn push_front(&mut self, priority: Priority, frame: bytes::Bytes) {
        if priority.is_high() {
            self.high_write_buf.push_front(frame);
        } else {
            self.write_buf.push_front(frame);
        }
    }

    fn push_back(&mut self, priority: Priority, frame: bytes::Bytes) {
        if priority.is_high() {
            self.high_write_buf.push_back(frame);
        } else {
            self.write_buf.push_back(frame);
        }
    }

    /// Sink `start_send` Ready -> data send to buffer
    /// Sink `start_send` NotReady -> buffer full need poll complete
    #[inline]
    fn send_inner(
        &mut self,
        cx: &mut Context,
        frame: bytes::Bytes,
        priority: Priority,
    ) -> Result<bool, io::Error> {
        let data_size = frame.len();
        let mut sink = Pin::new(&mut self.substream);

        match sink.as_mut().poll_ready(cx)? {
            Poll::Ready(()) => {
                sink.as_mut().start_send(frame)?;
                self.context.decr_pending_data_size(data_size);
                Ok(false)
            }
            Poll::Pending => {
                self.push_front(priority, frame);
                self.poll_complete(cx)?;
                Ok(true)
            }
        }
    }

    fn poll_complete(&mut self, cx: &mut Context) -> Result<bool, io::Error> {
        match Pin::new(&mut self.substream).poll_flush(cx) {
            Poll::Pending => Ok(true),
            Poll::Ready(res) => res.map(|_| false),
        }
    }

    /// Send data to the lower `yamux` sub stream
    fn send_data(&mut self, cx: &mut Context) -> Result<(), io::Error> {
        while let Some(frame) = self.high_write_buf.pop_front() {
            if self.send_inner(cx, frame, Priority::High)? {
                return Ok(());
            }
        }

        while let Some(frame) = self.write_buf.pop_front() {
            if self.send_inner(cx, frame, Priority::Normal)? {
                return Ok(());
            }
        }

        self.poll_complete(cx)?;

        Ok(())
    }

    #[inline]
    fn flush(&mut self, cx: &mut Context) -> Result<(), io::Error> {
        self.poll_complete(cx)?;
        if !self.event_sender.is_empty()
            || !self.write_buf.is_empty()
            || !self.high_write_buf.is_empty()
        {
            self.output(cx);

            self.send_data(cx)
        } else {
            Ok(())
        }
    }

    /// Handling commands send by session
    fn handle_proto_event(&mut self, cx: &mut Context, event: ProtocolEvent, priority: Priority) {
        match event {
            ProtocolEvent::Message { data } => {
                self.push_back(priority, data);

                if let Err(err) = self.send_data(cx) {
                    // Whether it is a read send error or a flush error,
                    // the most essential problem is that there is a problem with the external network.
                    // Close the protocol stream directly.
                    debug!(
                        "protocol [{}] close because of extern network",
                        self.proto_id
                    );
                    self.record_error(err);
                }
            }
            ProtocolEvent::Close { .. } => {
                self.write_buf.clear();
                self.dead = true;
            }
            _ => (),
        }
    }

    fn recv_event(&mut self, cx: &mut Context) -> Poll<Option<()>> {
        if self.dead {
            return Poll::Ready(None);
        }

        if write_buf_over_threshold(
            self.write_buf.len(),
            self.high_write_buf.len(),
            self.config.send_event_size(),
        ) {
            return Poll::Pending;
        }

        match Pin::new(&mut self.event_receiver).as_mut().poll_next(cx) {
            Poll::Ready(Some((priority, event))) => {
                self.handle_proto_event(cx, event, priority);
                Poll::Ready(Some(()))
            }
            Poll::Ready(None) => {
                // Must be session close
                self.dead = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn queue_error(&mut self, error: io::Error) {
        if !self.error_recorded {
            self.error_recorded = true;
            self.event_sender.push(ProtocolEvent::Error {
                proto_id: self.proto_id,
                error,
            });
        }
    }

    fn poll_close_substream(&mut self, cx: &mut Context) -> Poll<()> {
        loop {
            match Pin::new(&mut self.substream).poll_close(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => return Poll::Ready(()),
                Poll::Ready(Err(e)) => match take_encode_error(e) {
                    Ok(encode_err) => {
                        self.queue_error(encode_err);
                        // `SplitSink::poll_close` returned the deferred encode error
                        // before closing the underlying transport; loop to drive
                        // actual transport shutdown now that the slot is empty.
                    }
                    Err(e) => {
                        log::trace!("sub stream poll shutdown err {}", e);
                        return Poll::Ready(());
                    }
                },
            }
        }
    }

    /// Record a stream error so `ProtocolEvent::Error` is queued immediately
    /// (unless it is a benign transport disconnect error) before `ProtocolEvent::Close`.
    /// Tagged `EncodeError` values are unwrapped and always preserved verbatim.
    fn record_error(&mut self, error: io::Error) {
        self.dead = true;
        match take_encode_error(error) {
            Ok(encode_err) => self.queue_error(encode_err),
            Err(io_err) => {
                if !is_ignorable_close_error(&io_err) {
                    self.queue_error(io_err);
                }
            }
        }
    }

    fn close_proto_stream(&mut self, cx: &mut Context) -> Poll<()> {
        self.event_receiver.close();
        if !self.context.closed.load(Ordering::SeqCst) {
            if self.poll_close_substream(cx).is_pending() {
                if !self.event_sender.is_empty() {
                    self.output(cx);
                }
                return Poll::Pending;
            }
        } else {
            let _ignore = self.poll_close_substream(cx);
        }
        if !self.context.closed.load(Ordering::SeqCst) {
            let (mut sender, mut events) = self.event_sender.take();
            events.push_back(ProtocolEvent::Close {
                id: self.id,
                proto_id: self.proto_id,
            });
            crate::runtime::spawn(async move {
                let mut iter = iter(events).map(Ok);
                if let Err(e) = sender.send_all(&mut iter).await {
                    debug!("stream close event send to session error: {:?}", e)
                }
            });
        } else {
            self.output(cx);
        }
        Poll::Ready(())
    }

    #[inline]
    fn output(&mut self, cx: &mut Context) {
        if let SendResult::Disconnect = self.event_sender.try_send(cx) {
            debug!("proto send to session error: disconnect, may be kill by remote");
            self.dead = true;
        }
    }
}

impl<U> Stream for SubstreamWritePart<U>
where
    U: Codec + Unpin,
{
    type Item = ();

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
        // double check here
        if self.dead || self.context.closed.load(Ordering::SeqCst) {
            debug!(
                "Substream({}) finished, self.dead || self.context.closed.load(Ordering::SeqCst), head",
                self.id
            );
            if self.close_proto_stream(cx).is_pending() {
                return Poll::Pending;
            }
            return Poll::Ready(None);
        }

        if let Err(err) = self.flush(cx) {
            debug!(
                "Substream({}) finished with flush error: {:?}",
                self.id, err
            );
            self.record_error(err);
            if self.close_proto_stream(cx).is_pending() {
                return Poll::Pending;
            }
            return Poll::Ready(None);
        }

        debug!(
            "Substream({}) write buf: {}, read buf: {}",
            self.id,
            self.write_buf.len(),
            self.event_sender.len()
        );

        futures::ready!(crate::runtime::poll_proceed(cx));

        let is_pending = self.recv_event(cx).is_pending();

        if self.dead || self.context.closed.load(Ordering::SeqCst) {
            if self.close_proto_stream(cx).is_pending() {
                return Poll::Pending;
            }
            return Poll::Ready(None);
        }

        if is_pending {
            Poll::Pending
        } else {
            Poll::Ready(Some(()))
        }
    }
}

/// Protocol Stream read part
pub struct SubstreamReadPart {
    pub(crate) substream: SplitStream<Framed<SubstreamInner, Box<dyn Codec + Send + 'static>>>,
    pub(crate) before_receive: Option<BeforeReceive>,
    pub(crate) proto_id: ProtocolId,
    pub(crate) stream_id: StreamId,
    pub(crate) version: String,
    pub(crate) close_sender: priority_mpsc::Sender<ProtocolEvent>,
}

impl SubstreamReadPart {
    /// protocol id of this stream
    pub fn protocol_id(&self) -> ProtocolId {
        self.proto_id
    }
    /// protocol version
    pub fn version(&self) -> &str {
        self.version.as_str()
    }
}

impl Drop for SubstreamReadPart {
    fn drop(&mut self) {
        let mut sender = self.close_sender.clone();
        let id = self.stream_id;
        let pid = self.proto_id;
        crate::runtime::spawn(async move {
            let _ignore = sender
                .send(ProtocolEvent::Close { id, proto_id: pid })
                .await;
        });
    }
}

impl Stream for SubstreamReadPart {
    type Item = Result<bytes::Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
        futures::ready!(crate::runtime::poll_proceed(cx));
        match self.substream.poll_next_unpin(cx) {
            Poll::Ready(Some(Ok(data))) => {
                let data = match self.before_receive {
                    Some(ref function) => match function(data) {
                        Ok(data) => data,
                        Err(err) => {
                            return Poll::Ready(Some(Err(err)));
                        }
                    },
                    None => data.freeze(),
                };
                Poll::Ready(Some(Ok(data)))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub(crate) struct SubstreamWritePartBuilder {
    id: StreamId,
    proto_id: ProtocolId,
    config: SessionConfig,

    context: Arc<SessionContext>,

    /// Send event to session
    event_sender: mpsc::Sender<ProtocolEvent>,
    /// Receive events from session
    event_receiver: priority_mpsc::Receiver<ProtocolEvent>,
}

impl SubstreamWritePartBuilder {
    pub fn new(
        event_sender: mpsc::Sender<ProtocolEvent>,
        event_receiver: priority_mpsc::Receiver<ProtocolEvent>,
        context: Arc<SessionContext>,
    ) -> Self {
        SubstreamWritePartBuilder {
            event_receiver,
            event_sender,
            context,
            id: 0,
            proto_id: 0.into(),
            config: SessionConfig::default(),
        }
    }

    pub fn stream_id(mut self, id: StreamId) -> Self {
        self.id = id;
        self
    }

    pub fn proto_id(mut self, id: ProtocolId) -> Self {
        self.proto_id = id;
        self
    }

    pub fn config(mut self, config: SessionConfig) -> Self {
        self.config = config;
        self
    }

    pub fn build<U>(
        self,
        substream: SplitSink<Framed<SubstreamInner, U>, bytes::Bytes>,
    ) -> SubstreamWritePart<U>
    where
        U: Codec,
    {
        SubstreamWritePart {
            substream,
            id: self.id,
            proto_id: self.proto_id,
            config: self.config,
            context: self.context,

            high_write_buf: VecDeque::new(),

            write_buf: VecDeque::new(),
            dead: false,
            error_recorded: false,

            event_sender: Buffer::new(self.event_sender),
            event_receiver: self.event_receiver,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::write_buf_over_threshold;

    /// Both queues empty are far below the threshold: recv is allowed.
    #[test]
    fn write_buf_over_threshold_returns_false_when_both_empty() {
        assert!(!write_buf_over_threshold(0, 0, 1));
    }

    /// Normal path: `write_buf` alone exceeding the threshold is enough to
    /// stop reading more events. This is the historical behavior and must be
    /// preserved.
    #[test]
    fn write_buf_over_threshold_blocks_when_normal_full() {
        assert!(write_buf_over_threshold(2, 0, 1));
    }

    /// Regression for the high-priority queue bypass:
    /// prior to the fix, `high_write_buf` could grow without bound while
    /// `write_buf` stayed empty, so this predicate would report `false`
    /// even though buffered high-priority frames were already piling up.
    #[test]
    fn write_buf_over_threshold_blocks_when_high_full() {
        assert!(write_buf_over_threshold(0, 2, 1));
    }

    /// Boundary check: `<=` must not trigger backpressure. `send_event_size`
    /// itself is still "acceptable"; only strictly greater than is blocking.
    #[test]
    fn write_buf_over_threshold_at_boundary_is_not_blocking() {
        assert!(!write_buf_over_threshold(1, 1, 1));
        assert!(!write_buf_over_threshold(0, 1, 1));
        assert!(!write_buf_over_threshold(1, 0, 1));
    }

    /// Both queues over: still blocked (belt and suspenders).
    #[test]
    fn write_buf_over_threshold_blocks_when_both_full() {
        assert!(write_buf_over_threshold(5, 5, 1));
    }

    #[test]
    fn substream_codec_maps_truncated_eof_to_unexpected_eof() {
        use bytes::BytesMut;
        use std::io::ErrorKind;
        use tokio_util::codec::{Decoder, length_delimited};

        let mut codec = super::SubstreamCodec(
            length_delimited::Builder::new()
                .max_frame_length(64)
                .new_codec(),
        );

        // Clean EOF on empty buffer returns Ok(None).
        let mut empty = BytesMut::new();
        assert_eq!(codec.decode_eof(&mut empty).unwrap(), None);

        // Complete valid frame at EOF is still decoded.
        let mut complete = BytesMut::from(&[0u8, 0, 0, 2, b'o', b'k'][..]);
        assert_eq!(
            codec.decode_eof(&mut complete).unwrap().as_deref(),
            Some(&b"ok"[..])
        );
        assert_eq!(codec.decode_eof(&mut complete).unwrap(), None);

        // Truncated frame at EOF maps `ErrorKind::Other` to `ErrorKind::UnexpectedEof`.
        let mut truncated = BytesMut::from(&[0u8, 0, 0, 32, 1, 2, 3][..]);
        let err = codec.decode_eof(&mut truncated).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);

        // Oversized frame header at EOF still surfaces `ErrorKind::InvalidData`.
        let mut fresh_codec = super::SubstreamCodec(
            length_delimited::Builder::new()
                .max_frame_length(64)
                .new_codec(),
        );
        let mut oversized = BytesMut::from(&[0u8, 0, 1, 0, 1, 2, 3, 4][..]);
        let err = fresh_codec.decode_eof(&mut oversized).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn substream_codec_preserves_custom_other_error_at_eof() {
        use bytes::{Bytes, BytesMut};
        use std::io::{self, ErrorKind};
        use tokio_util::codec::{Decoder, Encoder};

        struct CustomEofOtherCodec;

        impl Decoder for CustomEofOtherCodec {
            type Item = BytesMut;
            type Error = io::Error;

            fn decode(&mut self, _src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
                Ok(None)
            }

            fn decode_eof(
                &mut self,
                buf: &mut BytesMut,
            ) -> Result<Option<Self::Item>, Self::Error> {
                if !buf.is_empty() {
                    Err(io::Error::other("custom eof error"))
                } else {
                    Ok(None)
                }
            }
        }

        impl Encoder<Bytes> for CustomEofOtherCodec {
            type Error = io::Error;

            fn encode(&mut self, item: Bytes, dst: &mut BytesMut) -> Result<(), Self::Error> {
                dst.extend_from_slice(&item);
                Ok(())
            }
        }

        let mut codec = super::SubstreamCodec(CustomEofOtherCodec);
        let mut remaining = BytesMut::from(&b"leftover"[..]);
        let err = codec.decode_eof(&mut remaining).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Other);
        assert_eq!(err.to_string(), "custom eof error");
    }

    #[test]
    fn encode_failure_truncates_partial_output_buffer() {
        use bytes::{Bytes, BytesMut};
        use std::io::{self, ErrorKind};
        use tokio_util::codec::{Decoder, Encoder};

        struct PartialWriteFailCodec;

        impl Decoder for PartialWriteFailCodec {
            type Item = BytesMut;
            type Error = io::Error;

            fn decode(&mut self, _src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
                Ok(None)
            }
        }

        impl Encoder<Bytes> for PartialWriteFailCodec {
            type Error = io::Error;

            fn encode(&mut self, _item: Bytes, dst: &mut BytesMut) -> Result<(), Self::Error> {
                dst.extend_from_slice(b"prefix");
                Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "failed mid-encode",
                ))
            }
        }

        for mut dst in [BytesMut::new(), BytesMut::from(&b"existing"[..])] {
            let expected = dst.clone();

            let mut substream_codec = super::SubstreamCodec(PartialWriteFailCodec);
            let err = substream_codec
                .encode(Bytes::from_static(b"x"), &mut dst)
                .unwrap_err();
            assert_eq!(dst, expected);
            let unwrapped = super::take_encode_error(err).unwrap();
            assert_eq!(unwrapped.kind(), ErrorKind::UnexpectedEof);

            let mut tag_codec = super::EncodeTagCodec(PartialWriteFailCodec);
            let err = tag_codec
                .encode(Bytes::from_static(b"x"), &mut dst)
                .unwrap_err();
            assert_eq!(dst, expected);
            let unwrapped = super::take_encode_error(err).unwrap();
            assert_eq!(unwrapped.kind(), ErrorKind::UnexpectedEof);
        }
    }

    #[tokio::test]
    async fn substream_write_part_delivers_encode_error_while_poll_close_is_pending() {
        use bytes::{Bytes, BytesMut};
        use futures::{SinkExt, StreamExt, channel::mpsc};
        use std::{
            fmt,
            io::{self, ErrorKind},
            sync::{
                Arc,
                atomic::{AtomicBool, AtomicUsize, Ordering},
            },
            time::Duration,
        };
        use tokio::io::{AsyncReadExt, duplex};
        use tokio_util::codec::{Decoder, Encoder, Framed, LengthDelimitedCodec};

        use super::{EncodeTagCodec, ProtocolEvent, SubstreamInner, SubstreamWritePartBuilder};
        use crate::{
            ProtocolId, SessionId,
            channel::mpsc as priority_mpsc,
            context::SessionContext,
            service::{SessionType, config::SessionConfig},
        };

        #[derive(Debug)]
        struct TestEncodeMarker;

        impl fmt::Display for TestEncodeMarker {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("test encode failure")
            }
        }

        impl std::error::Error for TestEncodeMarker {}

        struct TriggerFailCodec {
            inner: LengthDelimitedCodec,
        }

        impl Decoder for TriggerFailCodec {
            type Item = BytesMut;
            type Error = io::Error;

            fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
                self.inner.decode(src)
            }
        }

        impl Encoder<Bytes> for TriggerFailCodec {
            type Error = io::Error;

            fn encode(&mut self, item: Bytes, dst: &mut BytesMut) -> Result<(), Self::Error> {
                if item.as_ref() == b"boom" {
                    dst.extend_from_slice(b"prefix");
                    Err(io::Error::new(ErrorKind::UnexpectedEof, TestEncodeMarker))
                } else {
                    self.inner.encode(item, dst)
                }
            }
        }

        let (client_io, server_io) = duplex(512 * 1024);
        let mut client_yamux = yamux::Session::new_client(client_io, yamux::Config::default());
        let mut server_yamux = yamux::Session::new_server(server_io, yamux::Config::default());

        let client_stream = client_yamux.open_stream().unwrap();
        let client_yamux_task =
            tokio::spawn(async move { while let Some(Ok(_)) = client_yamux.next().await {} });
        let (server_stream_tx, server_stream_rx) = futures::channel::oneshot::channel();
        let server_yamux_task = tokio::spawn(async move {
            let mut server_stream_tx = Some(server_stream_tx);
            while let Some(Ok(stream)) = server_yamux.next().await {
                if let Some(tx) = server_stream_tx.take() {
                    let _ignore = tx.send(stream);
                }
            }
        });

        let proto_id = ProtocolId::new(1);
        let (event_tx, mut event_rx) = mpsc::channel(16);
        let (mut proto_tx, proto_rx) = priority_mpsc::channel(16);
        let closed = Arc::new(AtomicBool::new(false));
        let context = Arc::new(SessionContext::new(
            SessionId::new(1),
            "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
            SessionType::Outbound,
            None,
            Arc::clone(&closed),
            Arc::new(AtomicUsize::new(0)),
        ));

        let framed = Framed::new(
            SubstreamInner::Yamux(client_stream),
            EncodeTagCodec(TriggerFailCodec {
                inner: LengthDelimitedCodec::new(),
            }),
        );
        let (write_half, mut read_half) = framed.split();
        let read_half_task =
            tokio::spawn(async move { while let Some(Ok(_)) = read_half.next().await {} });
        let mut write_part = SubstreamWritePartBuilder::new(event_tx, proto_rx, context)
            .proto_id(proto_id)
            .stream_id(1)
            .config(SessionConfig::default())
            .build(write_half);

        let writer_done = Arc::new(AtomicBool::new(false));
        let writer_done_flag = Arc::clone(&writer_done);
        let writer_task = tokio::spawn(async move {
            while write_part.next().await.is_some() {}
            writer_done_flag.store(true, Ordering::SeqCst);
        });

        // 1. Fill yamux's 256 KiB stream window completely, then queue a small valid
        // frame (100 B + 4 B header < 8 KiB backpressure boundary) so it remains in
        // `Framed`'s write buffer while yamux window is 0.
        let window_fill = Bytes::from(vec![0x11; 256 * 1024 - 4]);
        let small_valid = Bytes::from(vec![0x22; 100]);
        proto_tx
            .send(ProtocolEvent::Message { data: window_fill })
            .await
            .unwrap();
        let mut server_stream = tokio::time::timeout(Duration::from_secs(5), server_stream_rx)
            .await
            .expect("server yamux stream accepted")
            .unwrap();
        proto_tx
            .send(ProtocolEvent::Message { data: small_valid })
            .await
            .unwrap();

        // 2. Trigger local encode error. `poll_close` will return `Pending` while
        // trying to flush the buffered 104-byte valid frame into the full yamux window,
        // yet `ProtocolEvent::Error` must be delivered immediately while close is pending.
        proto_tx
            .send(ProtocolEvent::Message {
                data: Bytes::from_static(b"boom"),
            })
            .await
            .unwrap();

        let first_event = tokio::time::timeout(Duration::from_secs(5), event_rx.next())
            .await
            .expect("ProtocolEvent::Error must be delivered while poll_close is pending")
            .expect("event_rx still open");
        match first_event {
            ProtocolEvent::Error {
                proto_id: pid,
                error,
            } => {
                assert_eq!(pid, proto_id);
                assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
                assert!(
                    error.get_ref().is_some_and(|e| e.is::<TestEncodeMarker>()),
                    "original inner encode error type must be preserved"
                );
            }
            other => panic!("expected ProtocolEvent::Error, got {other:?}"),
        }
        assert!(
            !writer_done.load(Ordering::SeqCst),
            "writer should still be pending on transport close while yamux window is full"
        );
        assert!(
            event_rx.try_recv().is_err(),
            "no Close or duplicate Error should arrive before transport close completes"
        );

        // 3. Drain the server yamux stream so window updates unblock `poll_close`.
        let mut received = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            server_stream.read_to_end(&mut received),
        )
        .await
        .expect("server stream should observe EOF once writer finishes close")
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), writer_task)
            .await
            .expect("writer task should exit after close completes")
            .unwrap();
        assert!(writer_done.load(Ordering::SeqCst));

        // 4. After the writer exits, only `ProtocolEvent::Close` follows (still 1 error total).
        let second_event = tokio::time::timeout(Duration::from_secs(5), event_rx.next())
            .await
            .expect("ProtocolEvent::Close expected after writer exits")
            .expect("Close event");
        assert!(
            matches!(second_event, ProtocolEvent::Close { proto_id: pid, .. } if pid == proto_id),
            "expected ProtocolEvent::Close, got {second_event:?}"
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(5), event_rx.next())
                .await
                .unwrap()
                .is_none(),
            "no duplicate Error or extra events after Close"
        );
        assert_eq!(
            received.len(),
            256 * 1024 + 104,
            "buffered valid frames must flush intact with zero bytes from failed encode"
        );

        read_half_task.abort();
        client_yamux_task.abort();
        server_yamux_task.abort();
    }
}
