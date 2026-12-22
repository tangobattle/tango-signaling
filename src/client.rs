use futures_util::TryStreamExt;
use prost::Message;

use crate::time;
use crate::ws;

pub type AbortReason = crate::proto::signaling::packet::abort::Reason;

/// The signaling websocket, whichever one this target has (see [`ws`]).
type SignalingStream = ws::Stream;

/// How long to wait for any signaling traffic before treating the websocket as
/// dead. The server echoes our pings, so a healthy idle connection reads at
/// least every `PING_INTERVAL`.
const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const PING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);

/// Backoff bounds for transparent reconnects while we're still waiting for the
/// peer to start the SDP exchange.
const MIN_RECONNECT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(500);
const MAX_RECONNECT_BACKOFF: std::time::Duration = std::time::Duration::from_secs(8);

/// How long the two peer connections get to find each other once the
/// descriptions are exchanged. (A browser with no candidate of its own never
/// gives up by itself.)
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45);

/// How long a connection that has failed before it ever came up is given to
/// recover, while the peer's candidates may still be on their way. A browser
/// reports `Failed` as soon as it has no pair left to try, so a connection that
/// can only go through a relay fails on the peer's first candidate, a LAN
/// address the relay refuses, and recovers when a reachable one arrives.
const FAILURE_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// How many times the first dial is tried when it fails on the transport. A
/// connection that drops mid-handshake is common on long, lossy routes (from
/// mainland China to Cloudflare's overseas edges, a TCP close without a TLS
/// close_notify reads as "unexpected end of file") and usually works on the
/// next try. With the backoff above, the tries span about 8 seconds of waits.
const INITIAL_DIAL_ATTEMPTS: u32 = 5;

/// One data channel's `(label, options)`. The caller owns the channel policy
/// (label / stream id / reliability) rather than this crate hardcoding it, and
/// passes every channel the session needs so they're all created together,
/// before the offer: [`connect`] recreates them on every transparent reconnect.
pub type ChannelSpec = (&'static str, deacy::ChannelOptions);

/// Build a fresh peer connection, create every requested channel on it, then
/// generate the offer. Returns as soon as the offer exists — ICE candidates are
/// trickled separately as they gather, so it ships before gathering finishes,
/// and any that arrived in the meantime come back for the caller to buffer.
/// Channels come back in the same order as `channels`.
async fn offer(
    config: deacy::Configuration,
    channels: &[ChannelSpec],
) -> Result<(deacy::PeerConnection, Vec<deacy::ChannelId>, String, Vec<String>), Error> {
    let mut peer_conn = deacy::PeerConnection::new(config)?;
    let ids = channels
        .iter()
        .map(|(label, options)| peer_conn.create_channel(label, *options))
        .collect::<Result<Vec<_>, _>>()?;
    let mut early_candidates = Vec::new();
    let sdp = describe(&mut peer_conn, deacy::SdpType::Offer, &mut early_candidates).await?;
    Ok((peer_conn, ids, sdp, early_candidates))
}

/// Make this side's description, and wait for it: a browser makes one in its
/// own time. Candidates gathered while we wait are buffered, exactly as the
/// exchange loop buffers them.
async fn describe(
    peer_conn: &mut deacy::PeerConnection,
    sdp_type: deacy::SdpType,
    pending_local_candidates: &mut Vec<String>,
) -> Result<String, Error> {
    peer_conn.set_local_description(sdp_type)?;
    loop {
        match peer_conn.event().await {
            Some(deacy::Event::Description(sdp)) => return Ok(sdp),
            Some(deacy::Event::Candidate(c)) => pending_local_candidates.push(c),
            // (A description the browser couldn't make fails the connection.)
            Some(deacy::Event::State(deacy::State::Failed)) => return Err(Error::PeerConnectionFailed),
            None => return Err(Error::PeerConnectionClosed),
            Some(_) => continue,
        }
    }
}

/// Encode and send one signaling `Packet` over the websocket.
async fn send_signal(
    stream: &mut SignalingStream,
    which: crate::proto::signaling::packet::Which,
) -> Result<(), ws::Error> {
    ws::send_binary(
        stream,
        crate::proto::signaling::Packet { which: Some(which) }.encode_to_vec(),
    )
    .await
}

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("signaling abort: {0:?}")]
    ServerAbort(AbortReason),

    // Boxed: tungstenite's Error is ~136 bytes and would dominate the
    // size of every Result<_, Error> in the crate.
    #[error("websocket: {0:?}")]
    Websocket(Box<ws::Error>),

    #[error("io: {0:?}")]
    Io(#[from] std::io::Error),

    #[error("prost decode error: {0:?}")]
    ProstDecode(#[from] prost::DecodeError),

    #[error("url parse error: {0:?}")]
    UrlParse(#[from] url::ParseError),

    #[error("invalid packet: not a binary frame")]
    InvalidPacket,

    #[error("unexpected packet: {0:?}")]
    UnexpectedPacket(crate::proto::signaling::Packet),

    #[error("peer connection: {0}")]
    PeerConnection(#[from] deacy::Error),

    #[error("peer connection unexpectedly disconnected")]
    PeerConnectionDisconnected,

    #[error("peer connection failed")]
    PeerConnectionFailed,

    #[error("peer connection unexpectedly closed")]
    PeerConnectionClosed,
}

impl From<ws::Error> for Error {
    fn from(e: ws::Error) -> Self {
        Error::Websocket(Box::new(e))
    }
}

impl Error {
    /// The server's `Abort` body, as returned with an HTTP 400 during
    /// the handshake.
    pub(crate) fn server_abort(body: &[u8]) -> Self {
        match crate::proto::signaling::packet::Abort::decode(body) {
            Ok(abort) => Error::ServerAbort(AbortReason::try_from(abort.reason).unwrap_or_default()),
            Err(e) => Error::ProstDecode(e),
        }
    }
}

/// Whether an error is a transport-level hiccup that a reconnect might paper
/// over (websocket dropped, timed out, reset, EOF) as opposed to a definitive
/// protocol-level rejection (server abort, malformed/unexpected packet, bad
/// SDP). Only the former is worth retrying transparently.
fn is_transient(e: &Error) -> bool {
    match e {
        Error::Io(_) => true,
        Error::Websocket(e) => ws::is_transient(e),
        _ => false,
    }
}

/// The successful outcome of [`connect`]: the connected peer connection and its
/// channels, plus both ends' DTLS certificate fingerprints (raw SHA-256
/// digest bytes) as observed during the SDP exchange. The fingerprints let the
/// caller bind a later reconnect rendezvous to *this* connection's cryptographic
/// identities — per-connection, high-entropy, never persisted — rather than to a
/// value (like a game RNG seed) that might leak through other channels.
///
/// `local_dtls_fingerprint` is parsed from our own offer/answer SDP;
/// `peer_dtls_fingerprint` from the remote description the connection verified
/// against the peer's certificate. Either may be empty if it couldn't be parsed
/// — callers must tolerate that.
pub struct Connected {
    pub peer_conn: deacy::PeerConnection,
    /// In the order they were asked for.
    pub channels: Vec<deacy::ChannelId>,
    /// What the connection said of its channels before it was up: these come
    /// before its next event.
    pub early_events: Vec<deacy::Event>,
    /// Whether our description was the offer, rather than the answer.
    pub is_offerer: bool,
    pub local_dtls_fingerprint: Vec<u8>,
    pub peer_dtls_fingerprint: Vec<u8>,
}

#[cfg(not(target_arch = "wasm32"))]
pub type Connecting = futures_util::future::BoxFuture<'static, Result<Connected, Error>>;

/// The same, minus `Send`: in a browser this future holds JS handles
/// pinned to their thread, and there is no other thread to send it to.
#[cfg(target_arch = "wasm32")]
pub type Connecting = futures_util::future::LocalBoxFuture<'static, Result<Connected, Error>>;

/// Parse a DTLS certificate fingerprint out of an SDP blob, returning the raw
/// SHA-256 digest bytes. SDP carries it as an `a=fingerprint:sha-256 <hex>`
/// attribute whose value is colon-separated, hex-encoded octets (e.g.
/// `AA:BB:...`). Returns `None` if there's no SHA-256 fingerprint line or it
/// doesn't decode; only `sha-256` is accepted (what everyone emits).
fn parse_dtls_fingerprint(sdp: &str) -> Option<Vec<u8>> {
    for line in sdp.lines() {
        let Some(rest) = line.trim().strip_prefix("a=fingerprint:") else {
            continue;
        };
        let mut parts = rest.splitn(2, ' ');
        let algo = parts.next()?;
        if !algo.eq_ignore_ascii_case("sha-256") {
            continue;
        }
        let Some(hex) = parts.next() else { continue };
        let bytes: Option<Vec<u8>> = hex
            .split(':')
            .map(|octet| u8::from_str_radix(octet.trim(), 16).ok())
            .collect();
        match bytes {
            Some(b) if !b.is_empty() => return Some(b),
            _ => continue,
        }
    }
    None
}

/// Bring up a fresh signaling websocket end to end: connect, read the server's
/// `Hello`, build a new peer connection from the offered ICE servers, and send
/// our `Start`. This is the unit we re-run on a transparent reconnect, so every
/// attempt gets fresh ICE credentials and a brand-new local offer.
async fn establish(
    addr: &str,
    session_id: &str,
    use_relay: Option<bool>,
    protocol_version: u32,
    connection_id: &[u8],
    channels: &[ChannelSpec],
) -> Result<
    (
        SignalingStream,
        deacy::PeerConnection,
        Vec<deacy::ChannelId>,
        String,
        Vec<String>,
    ),
    Error,
> {
    // Everything the server sees before the first frame goes in the query
    // string, on every target: a browser's `WebSocket` can't carry request
    // headers, so putting the protocol version in one natively would just give
    // the server two dialects of the same connection to understand.
    let mut url = url::Url::parse(addr)?;
    url.set_query(Some(
        &url::form_urlencoded::Serializer::new(String::new())
            .append_pair("session_id", session_id)
            .append_pair("protocol_version", &format!("{protocol_version:x}"))
            .finish(),
    ));

    let mut signaling_stream = ws::connect(&url).await?;

    let Some(raw) = signaling_stream.try_next().await? else {
        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "stream ended early").into());
    };

    let packet = match ws::classify(raw) {
        ws::Frame::Binary(d) => crate::proto::signaling::Packet::decode(d.as_slice())?,
        _ => return Err(Error::InvalidPacket),
    };

    let hello = match packet.which {
        Some(crate::proto::signaling::packet::Which::Hello(hello)) => hello,
        // A server with no intention of matchmaking for us — one that
        // won't speak our protocol version — has nothing to put in a
        // `Hello` and says so straight away. Read the reason here as
        // well as mid-stream, so a rejection that arrives before the
        // exchange has begun is still a reason rather than a surprise.
        Some(crate::proto::signaling::packet::Which::Abort(abort)) => {
            return Err(Error::ServerAbort(
                AbortReason::try_from(abort.reason).unwrap_or_default(),
            ))
        }
        // Rebuilt rather than matched by reference: `which` is moved by
        // the arms above, and the error wants the whole packet.
        which => return Err(Error::UnexpectedPacket(crate::proto::signaling::Packet { which })),
    };

    log::info!("hello received from signaling stream: {:?}", hello);

    let ice_servers = hello
        .ice_servers
        .into_iter()
        .map(|mut server| {
            if use_relay == Some(false) {
                server
                    .urls
                    .retain(|url| !url.starts_with("turn:") && !url.starts_with("turns:"));
            }
            deacy::IceServer {
                urls: server.urls,
                username: server.username.unwrap_or_default(),
                credential: server.credential.unwrap_or_default(),
            }
        })
        .filter(|server| !server.urls.is_empty())
        .collect();
    let config = deacy::Configuration {
        ice_servers,
        relay_only: use_relay == Some(true),
        #[cfg(not(target_arch = "wasm32"))]
        native: deacy::Options {
            checks_for: CONNECT_TIMEOUT,
            ..Default::default()
        },
    };
    let (peer_conn, ids, offer_sdp, early_candidates) = offer(config, channels).await?;

    ws::send_binary(
        &mut signaling_stream,
        crate::proto::signaling::Packet {
            which: Some(crate::proto::signaling::packet::Which::Start(
                crate::proto::signaling::packet::Start {
                    protocol_version,
                    offer_sdp: offer_sdp.clone(),
                    connection_id: connection_id.to_vec(),
                },
            )),
        }
        .encode_to_vec(),
    )
    .await?;

    Ok((signaling_stream, peer_conn, ids, offer_sdp, early_candidates))
}

/// Outcome of waiting on a single signaling websocket for the peer to begin the
/// SDP exchange.
enum WaitOutcome {
    /// We received the peer's `Offer` (and answered it) or `Answer` (and applied
    /// it). The peer has committed to this handshake — `peer_conn` now holds the
    /// remote description and we proceed to the ICE phase. Carries both sides'
    /// SDP as exchanged.
    Exchanged {
        /// The answer we sent, when we were the polite side. `None` when we
        /// offered — the offer we already have stands as our local SDP.
        local_sdp: Option<String>,
        remote_sdp: String,
    },
    /// The websocket dropped (closed / reset / timed out / EOF) *before* the peer
    /// sent any SDP. Nothing is committed on either side, so it's safe to throw
    /// this connection away and reconnect from scratch.
    Dropped(Error),
}

/// Pump the signaling websocket, keeping it alive with pings, until either the
/// peer starts the SDP exchange or the connection drops underneath us.
///
/// The key invariant: once the peer has sent an `Offer` or `Answer`, both sides
/// are committed to *this* set of SDPs, so any subsequent failure is fatal and
/// propagates as `Err`. Only failures observed strictly before the peer says
/// anything become `Dropped`, which the caller may transparently reconnect.
async fn wait_for_exchange(
    signaling_stream: &mut SignalingStream,
    peer_conn: &mut deacy::PeerConnection,
    pending_local_candidates: &mut Vec<String>,
) -> Result<WaitOutcome, Error> {
    let mut ping_interval = time::Ticker::every(PING_INTERVAL);

    loop {
        let raw = tokio::select! {
            // Drain our own ICE candidates as they gather, buffering them until
            // the SDP exchange completes (the peer can't accept them before it
            // has our offer/answer); they're flushed right after. No connection
            // state can change before a remote description exists, so anything
            // else is ignored.
            event = peer_conn.event() => {
                match event {
                    Some(deacy::Event::Candidate(c)) => pending_local_candidates.push(c),
                    None => return Err(Error::PeerConnectionClosed),
                    Some(_) => {}
                }
                continue;
            }
            _ = ping_interval.tick() => {
                if let Err(e) = ws::send_binary(
                    signaling_stream,
                    crate::proto::signaling::Packet {
                        which: Some(crate::proto::signaling::packet::Which::Ping(
                            crate::proto::signaling::packet::Ping {},
                        )),
                    }
                    .encode_to_vec(),
                )
                .await
                {
                    // Couldn't even send a keepalive: the socket is gone.
                    return Ok(WaitOutcome::Dropped(e.into()));
                }
                continue;
            }
            result = time::timeout(READ_TIMEOUT, signaling_stream.try_next()) => {
                match result {
                    // No traffic at all within the timeout: treat as a dead socket.
                    Err(_elapsed) => {
                        return Ok(WaitOutcome::Dropped(
                            std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out").into(),
                        ));
                    }
                    // Read error off the socket.
                    Ok(Err(e)) => return Ok(WaitOutcome::Dropped(e.into())),
                    // Clean EOF before the peer said anything.
                    Ok(Ok(None)) => {
                        return Ok(WaitOutcome::Dropped(
                            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "stream ended early").into(),
                        ));
                    }
                    Ok(Ok(Some(raw))) => raw,
                }
            }
        };

        let packet = match ws::classify(raw) {
            ws::Frame::Binary(d) => crate::proto::signaling::Packet::decode(d.as_slice())?,
            // A ping is answered below this API — tungstenite queues the
            // pong itself, and a browser's socket never surfaces one.
            ws::Frame::Ignored => {
                continue;
            }
            // The server closed the socket on us before any exchange happened
            // (e.g. it dropped the session). Safe to reconnect.
            ws::Frame::Closed => {
                return Ok(WaitOutcome::Dropped(ws::closed().into()));
            }
        };

        match &packet.which {
            Some(crate::proto::signaling::packet::Which::Ping(_)) => continue,
            Some(crate::proto::signaling::packet::Which::Abort(abort)) => {
                return Err(Error::ServerAbort(
                    AbortReason::try_from(abort.reason).unwrap_or_default(),
                ))
            }
            Some(crate::proto::signaling::packet::Which::Offer(offer)) => {
                log::info!(
                    "received an offer, this is the polite side. rolling back our local description and switching to answer"
                );

                // From here on the peer has committed to this offer: any failure
                // is fatal, never a reconnect.
                // (The peer's offer takes the place of ours.)
                peer_conn.set_remote_description(deacy::SdpType::Offer, &offer.sdp)?;
                let answer_sdp = describe(peer_conn, deacy::SdpType::Answer, pending_local_candidates).await?;
                ws::send_binary(
                    signaling_stream,
                    crate::proto::signaling::Packet {
                        which: Some(crate::proto::signaling::packet::Which::Answer(
                            crate::proto::signaling::packet::Answer {
                                sdp: answer_sdp.clone(),
                            },
                        )),
                    }
                    .encode_to_vec(),
                )
                .await?;
                log::info!("sent answer to impolite side");
                return Ok(WaitOutcome::Exchanged {
                    local_sdp: Some(answer_sdp),
                    remote_sdp: offer.sdp.clone(),
                });
            }
            Some(crate::proto::signaling::packet::Which::Answer(answer)) => {
                log::info!("received an answer, this is the impolite side");

                peer_conn.set_remote_description(deacy::SdpType::Answer, &answer.sdp)?;
                return Ok(WaitOutcome::Exchanged {
                    // We offered, so the offer we sent is still our local SDP.
                    local_sdp: None,
                    remote_sdp: answer.sdp.clone(),
                });
            }
            _ => {
                return Err(Error::UnexpectedPacket(packet));
            }
        }
    }
}

pub async fn connect(
    addr: &str,
    session_id: &str,
    use_relay: Option<bool>,
    protocol_version: u32,
    channels: Vec<ChannelSpec>,
) -> Result<Connecting, Error> {
    // A stable id for this logical connection attempt, sent with every `Start`.
    // It survives transparent reconnects, so when our offerer socket drops and
    // we re-dial with a fresh offer, the server recognizes the matching id and
    // replaces our stale offer instead of mistaking the new socket for the
    // answering peer.
    let connection_id: [u8; 16] = rand::random();

    // The initial dial retries transport hiccups a few times, then surfaces the
    // failure to the caller (so "couldn't reach the matchmaking server" is still
    // reported promptly); a rejection is surfaced at once. Unbounded transparent
    // reconnects only kick in once we've successfully connected at least once.
    let mut backoff = MIN_RECONNECT_BACKOFF;
    let mut attempt = 1;
    let (mut signaling_stream, mut peer_conn, mut ids, mut local_sdp, early_candidates) = loop {
        match establish(addr, session_id, use_relay, protocol_version, &connection_id, &channels).await {
            Ok(established) => break established,
            Err(e) if attempt < INITIAL_DIAL_ATTEMPTS && is_transient(&e) => {
                log::warn!("signaling dial attempt {attempt} failed ({e}); retrying in {backoff:?}");
                time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_RECONNECT_BACKOFF);
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    };

    let addr = addr.to_owned();
    let session_id = session_id.to_owned();

    Ok(Box::pin(async move {
        // Local ICE candidates gathered before the peer has our SDP — buffered by
        // `wait_for_exchange`, flushed once the exchange completes. Starts with
        // whatever gathered while we were waiting on the offer.
        let mut pending_local_candidates: Vec<String> = early_candidates;

        // Wait for the peer to start the SDP exchange. As long as the peer hasn't
        // started, a websocket drop is recoverable: tear everything down and dial
        // again with a fresh peer connection / offer.
        let mut is_offerer = true;
        let remote_sdp = loop {
            match wait_for_exchange(&mut signaling_stream, &mut peer_conn, &mut pending_local_candidates).await? {
                WaitOutcome::Exchanged {
                    local_sdp: answered,
                    remote_sdp,
                } => {
                    if let Some(answered) = answered {
                        local_sdp = answered;
                        is_offerer = false;
                    }
                    break remote_sdp;
                }
                WaitOutcome::Dropped(reason) => {
                    log::warn!(
                        "signaling websocket dropped before the peer started exchanging ({reason}); reconnecting transparently"
                    );

                    let mut backoff = MIN_RECONNECT_BACKOFF;
                    loop {
                        match establish(
                            &addr,
                            &session_id,
                            use_relay,
                            protocol_version,
                            &connection_id,
                            &channels,
                        )
                        .await
                        {
                            Ok((s, p, i, sdp, early)) => {
                                signaling_stream = s;
                                peer_conn = p;
                                ids = i;
                                local_sdp = sdp;
                                // Fresh peer connection → the old buffer is stale;
                                // what this attempt has gathered so far replaces it.
                                pending_local_candidates = early;
                                log::info!("signaling reconnected; still waiting for the peer");
                                break;
                            }
                            Err(e) if is_transient(&e) => {
                                log::warn!("signaling reconnect attempt failed ({e}); retrying in {backoff:?}");
                                time::sleep(backoff).await;
                                backoff = (backoff * 2).min(MAX_RECONNECT_BACKOFF);
                            }
                            // A protocol-level rejection won't fix itself on retry.
                            Err(e) => return Err(e),
                        }
                    }
                }
            }
        };

        // Both ends' DTLS fingerprints, parsed from the SDP each side
        // committed to. The caller pairs them to derive a rendezvous id both
        // ends agree on.
        let local_dtls_fingerprint = parse_dtls_fingerprint(&local_sdp).unwrap_or_default();
        let peer_dtls_fingerprint = parse_dtls_fingerprint(&remote_sdp).unwrap_or_default();

        log::debug!("local sdp: {local_sdp}");
        log::debug!("remote sdp: {remote_sdp}");

        // Trickle phase: both peers now hold each other's SDP. Flush the
        // candidates we buffered during the exchange, then keep the websocket
        // open to trickle new local candidates out and apply the peer's, until
        // our connection comes up. Each peer closes its own socket on `Connected`
        // (the server no longer closes them after the answer).
        for candidate in pending_local_candidates.drain(..) {
            let _ = send_signal(
                &mut signaling_stream,
                crate::proto::signaling::packet::Which::IceCandidate(crate::proto::signaling::packet::IceCandidate {
                    candidate,
                }),
            )
            .await;
        }

        let mut ping_interval = time::Ticker::every(PING_INTERVAL);

        // Whether the websocket can still bring the peer's candidates. Once it
        // has closed it must not be read again: it is ready at once, every time,
        // so this loop would never yield, which takes a core natively and freezes
        // the page in a browser.
        let mut signaling_open = true;

        // (The channels may open a moment before the connection says it is up.)
        let mut early_events = Vec::new();

        // Why the connection has failed, if it has, and how long it has left to
        // recover.
        let mut failure = None;
        let grace = time::sleep(FAILURE_GRACE);
        let deadline = time::sleep(CONNECT_TIMEOUT);
        futures_util::pin_mut!(grace, deadline);

        let outcome: Result<(), Error> = loop {
            // With no more candidates to come, a failure is final.
            if !signaling_open {
                if let Some(e) = failure.take() {
                    break Err(e);
                }
            }

            tokio::select! {
                // The peer connection's own events are the authority on when we're
                // up, and the source of the local candidates we trickle out.
                ev = peer_conn.event() => match ev {
                    Some(deacy::Event::Candidate(candidate)) => {
                        let _ = send_signal(
                            &mut signaling_stream,
                            crate::proto::signaling::packet::Which::IceCandidate(
                                crate::proto::signaling::packet::IceCandidate { candidate },
                            ),
                        )
                        .await;
                    }
                    Some(deacy::Event::State(state)) => match state {
                        deacy::State::Connected => break Ok(()),
                        deacy::State::Disconnected => {
                            failure = Some(Error::PeerConnectionDisconnected);
                            grace.set(time::sleep(FAILURE_GRACE));
                        }
                        deacy::State::Failed => {
                            failure = Some(Error::PeerConnectionFailed);
                            grace.set(time::sleep(FAILURE_GRACE));
                        }
                        // Final. If it failed first, that is the reason to give.
                        deacy::State::Closed => {
                            break Err(failure.take().unwrap_or(Error::PeerConnectionClosed));
                        }
                        deacy::State::Connecting => failure = None,
                    },
                    Some(deacy::Event::Description(_)) => {}
                    Some(event) => early_events.push(event),
                    None => break Err(failure.take().unwrap_or(Error::PeerConnectionClosed)),
                },
                // Incoming peer candidates over the websocket — best-effort: if
                // the socket dies here the already-exchanged candidates usually
                // suffice, so a read error isn't fatal; we keep waiting on the
                // connection state above.
                msg = time::timeout(READ_TIMEOUT, signaling_stream.try_next()), if signaling_open => {
                    match msg.map(|r| r.map(|m| m.map(ws::classify))) {
                        Ok(Ok(Some(ws::Frame::Binary(d)))) => if let Ok(crate::proto::signaling::Packet {
                            which: Some(crate::proto::signaling::packet::Which::IceCandidate(c)),
                        }) = crate::proto::signaling::Packet::decode(d.as_slice())
                        {
                            // Logged rather than swallowed: a rejected candidate
                            // is invisible otherwise, and enough of them means a
                            // connection that never leaves `new`.
                            if let Err(e) = peer_conn.add_remote_candidate(&c.candidate) {
                                log::warn!("signaling: peer candidate rejected: {e}");
                            }
                        },
                        Ok(Ok(Some(ws::Frame::Ignored))) | Err(_) => {}
                        Ok(Ok(Some(ws::Frame::Closed)) | Ok(None) | Err(_)) => signaling_open = false,
                    }
                }
                _ = grace.as_mut(), if failure.is_some() => {
                    break Err(failure.take().unwrap_or(Error::PeerConnectionFailed));
                }
                _ = deadline.as_mut() => break Err(Error::PeerConnectionFailed),
                _ = ping_interval.tick(), if signaling_open => {
                    let _ = send_signal(
                        &mut signaling_stream,
                        crate::proto::signaling::packet::Which::Ping(crate::proto::signaling::packet::Ping {}),
                    )
                    .await;
                }
            }
        };

        // Connected or failed — either way we're done with signaling. Closing is
        // best-effort; losing the close race must not fail a healthy bring-up.
        ws::close(&mut signaling_stream).await;
        outcome?;

        Ok(Connected {
            peer_conn,
            channels: ids,
            early_events,
            is_offerer,
            local_dtls_fingerprint,
            peer_dtls_fingerprint,
        })
    }))
}
