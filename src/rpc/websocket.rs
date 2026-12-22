//! Batch 61: true websocket streaming for explorer live tip
//! updates (`GET /events/ws`), alongside the batch-46 long-poll
//! (`GET /events/poll`, kept as fallback).
//!
//! Why a hand-rolled minimal RFC 6455 server instead of
//! tokio-tungstenite: `sha1` and `base64` are already in
//! Cargo.lock (transitive), so this adds no new crate to the
//! supply chain and no version-compat risk against hyper 1.x /
//! warp 0.4. The surface needed here is deliberately small —
//! server-push of tiny tip events, client frames are only
//! ping/pong/close (data messages are read-only-stream noise
//! and are ignored after validation) — and every parser rule
//! below is unit-tested, including the hostile cases:
//! unmasked client frames, oversized declared payloads
//! (rejected from the header, before any large allocation),
//! unknown opcodes, RSV bits, fragmented control frames,
//! non-minimal length encodings, invalid UTF-8 text, and
//! invalid close codes.
//!
//! Resource bounds (no anti-spam fee — rejected by the
//! Founder; bounds are caps/timeouts only):
//! - concurrent sessions capped by [`WsConnectionLimiter`]
//!   (default 64, same order as the long-poll waiter cap);
//! - inbound frame/message payload capped (default 16 KiB);
//! - server ping every 30 s, idle disconnect after 75 s
//!   without any inbound frame (pong counts);
//! - outbound writes time out after 10 s, so a slow consumer
//!   is disconnected instead of buffering unboundedly;
//! - tip broadcast uses a `tokio::sync::watch` channel: only
//!   the latest tip is retained, so a lagging session resyncs
//!   straight to the newest height — there is no per-client
//!   event queue to grow.
//!
//! Auth: `/events/poll` is a public GET (the API key gates
//! POSTs and fail-closed control endpoints). A websocket is a
//! long-lived connection, so this endpoint is stricter: when
//! `RPC_API_KEY` is configured, the upgrade must carry it via
//! `x-api-key` header (preferred) or `?api_key=` query
//! (browsers cannot set headers on `WebSocket`); when no key
//! is configured it is open, exactly like the long-poll. The
//! explorer falls back to long-poll when the upgrade is
//! rejected. Additionally, when `RPC_CORS_ORIGINS` is
//! configured, a browser `Origin` outside the allowlist is
//! rejected (browsers do not apply CORS to websockets, so
//! without this any site could open a socket from a visitor's
//! browser).

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use sha1::Digest as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

use crate::rpc::server::ct_eq;

/// Default cap on concurrent websocket sessions. Mirrors
/// `MAX_EVENT_POLL_WAITERS` (batch 46).
pub const DEFAULT_MAX_WS_CONNECTIONS: usize = 64;
/// Default cap on a single inbound frame payload and on a
/// reassembled fragmented message.
pub const DEFAULT_MAX_WS_PAYLOAD: usize = 16 * 1024;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub const OP_CONTINUATION: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

pub const CLOSE_NORMAL: u16 = 1000;
pub const CLOSE_GOING_AWAY: u16 = 1001;
pub const CLOSE_PROTOCOL: u16 = 1002;
pub const CLOSE_INVALID_UTF8: u16 = 1007;
pub const CLOSE_TOO_LARGE: u16 = 1009;
pub const CLOSE_IDLE: u16 = 1001;

/// One chain tip as streamed to explorer clients. Height is
/// serialized as a string, matching `/events/poll`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TipEvent {
    pub height: Option<u128>,
    pub hash: Option<String>,
}

impl TipEvent {
    pub fn to_json(&self, changed: bool) -> String {
        serde_json::json!({
            "type": "tip",
            "height": self.height.map(|h| h.to_string()),
            "hash": self.hash,
            "changed": changed,
        })
        .to_string()
    }
}

/// Session timing/size bounds. Defaults are production values;
/// tests inject millisecond-scale ones.
#[derive(Debug, Clone)]
pub struct WsConfig {
    pub max_payload: usize,
    pub ping_interval: Duration,
    pub idle_timeout: Duration,
    pub write_timeout: Duration,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            max_payload: DEFAULT_MAX_WS_PAYLOAD,
            ping_interval: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(75),
            write_timeout: Duration::from_secs(10),
        }
    }
}

/// How a session ended; returned for logging/tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsSessionEnd {
    ClientClose,
    ProtocolError(String),
    TooLarge,
    InvalidUtf8,
    IdleTimeout,
    SlowConsumer,
    Shutdown,
    IoError,
    TipSourceClosed,
}

/// Counting limiter for concurrent sessions (RAII guard).
#[derive(Debug)]
pub struct WsConnectionLimiter {
    count: AtomicUsize,
    cap: usize,
}

pub struct WsConnectionGuard {
    limiter: Arc<WsConnectionLimiter>,
}

impl WsConnectionLimiter {
    pub fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            count: AtomicUsize::new(0),
            cap: cap.max(1),
        })
    }

    pub fn try_acquire(self: &Arc<Self>) -> Option<WsConnectionGuard> {
        let prev = self.count.fetch_add(1, Ordering::SeqCst);
        if prev >= self.cap {
            self.count.fetch_sub(1, Ordering::SeqCst);
            None
        } else {
            Some(WsConnectionGuard {
                limiter: self.clone(),
            })
        }
    }

    pub fn active(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }
}

impl Drop for WsConnectionGuard {
    fn drop(&mut self) {
        self.limiter.count.fetch_sub(1, Ordering::SeqCst);
    }
}

/// `Sec-WebSocket-Accept` for a client key, or `None` when the
/// key is not base64 for exactly 16 bytes (RFC 6455 §4.1).
pub fn websocket_accept(key: &str) -> Option<String> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(key.trim())
        .ok()?;
    if decoded.len() != 16 {
        return None;
    }
    let mut hasher = sha1::Sha1::new();
    hasher.update(key.trim().as_bytes());
    hasher.update(WS_GUID.as_bytes());
    Some(
        base64::engine::general_purpose::STANDARD
            .encode(hasher.finalize()),
    )
}

fn header_has_token(headers: &HashMap<String, String>, name: &str, token: &str) -> bool {
    headers
        .get(name)
        .map(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case(token))
        })
        .unwrap_or(false)
}

/// True when the request asks for a websocket upgrade at all
/// (used to distinguish a plain GET, answered 426, from a
/// malformed upgrade attempt, answered 400).
pub fn is_upgrade_request(headers: &HashMap<String, String>) -> bool {
    header_has_token(headers, "upgrade", "websocket")
        || headers.contains_key("sec-websocket-key")
}

/// Validate a websocket opening handshake. On success returns
/// the `Sec-WebSocket-Accept` value; on failure an HTTP status
/// + message for a plain JSON error reply (no upgrade).
pub fn validate_handshake(
    method: &str,
    headers: &HashMap<String, String>,
) -> Result<String, (u16, String)> {
    if method != "GET" {
        return Err((405, "websocket upgrade requires GET".to_string()));
    }
    if !header_has_token(headers, "upgrade", "websocket") {
        return Err((400, "missing Upgrade: websocket header".to_string()));
    }
    if !header_has_token(headers, "connection", "upgrade") {
        return Err((400, "missing Connection: Upgrade header".to_string()));
    }
    match headers.get("sec-websocket-version").map(|v| v.trim()) {
        Some("13") => {}
        _ => {
            return Err((
                400,
                "unsupported Sec-WebSocket-Version (need 13)".to_string(),
            ))
        }
    }
    let key = headers
        .get("sec-websocket-key")
        .ok_or((400, "missing Sec-WebSocket-Key header".to_string()))?;
    websocket_accept(key)
        .ok_or((400, "invalid Sec-WebSocket-Key".to_string()))
}

/// Minimal percent-decoding for query values (`%XX`, `+`).
fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Extract one query parameter (first occurrence wins).
pub fn query_param<'a>(query: &'a str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

/// API-key gate for the upgrade. No key configured = open,
/// exactly like `/events/poll`; key configured = the upgrade
/// must present it via header (preferred) or `?api_key=`
/// query (browser `WebSocket` cannot set headers). Comparison
/// is constant-time via the server's `ct_eq`.
pub fn ws_authorized(
    expected: Option<&str>,
    header_key: Option<&str>,
    query: &str,
) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    if let Some(provided) = header_key {
        if ct_eq(provided, expected) {
            return true;
        }
    }
    match query_param(query, "api_key") {
        Some(provided) => ct_eq(&provided, expected),
        None => false,
    }
}

/// Browser-origin gate. No `Origin` (non-browser client) or
/// no configured allowlist = allowed, mirroring the existing
/// CORS behaviour for GETs; a present origin outside a
/// configured allowlist is rejected.
pub fn ws_origin_allowed(origin: Option<&str>, allowed: &[String]) -> bool {
    let Some(origin) = origin else {
        return true;
    };
    if allowed.is_empty() {
        return true;
    }
    let clean = origin.trim().trim_end_matches('/');
    allowed.iter().any(|o| o.eq_ignore_ascii_case(clean))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsError {
    Protocol(String),
    TooLarge,
    InvalidUtf8,
}

impl WsError {
    fn close_code(&self) -> u16 {
        match self {
            WsError::Protocol(_) => CLOSE_PROTOCOL,
            WsError::TooLarge => CLOSE_TOO_LARGE,
            WsError::InvalidUtf8 => CLOSE_INVALID_UTF8,
        }
    }
}

/// Parse one client frame from the front of `buf`.
/// `Ok(None)` = incomplete, need more bytes. All structural
/// rules are checked from the header alone where possible, so
/// an oversized declared payload is rejected before the body
/// arrives or any large allocation happens.
pub fn parse_frame(
    buf: &[u8],
    max_payload: usize,
) -> Result<Option<(Frame, usize)>, WsError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let (b0, b1) = (buf[0], buf[1]);
    let fin = b0 & 0x80 != 0;
    if b0 & 0x70 != 0 {
        return Err(WsError::Protocol(
            "RSV bits set without negotiated extension".to_string(),
        ));
    }
    let opcode = b0 & 0x0F;
    if !matches!(
        opcode,
        OP_CONTINUATION | OP_TEXT | OP_BINARY | OP_CLOSE | OP_PING | OP_PONG
    ) {
        return Err(WsError::Protocol(format!(
            "unknown opcode {opcode:#x}"
        )));
    }
    // RFC 6455 §5.3: a server MUST close on an unmasked
    // client frame.
    if b1 & 0x80 == 0 {
        return Err(WsError::Protocol(
            "unmasked client frame".to_string(),
        ));
    }
    let len7 = (b1 & 0x7F) as usize;
    let (payload_len, header_len) = match len7 {
        126 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            if len < 126 {
                return Err(WsError::Protocol(
                    "non-minimal length encoding".to_string(),
                ));
            }
            (len, 4)
        }
        127 => {
            if buf.len() < 10 {
                return Ok(None);
            }
            let raw = u64::from_be_bytes(buf[2..10].try_into().unwrap());
            if raw & (1u64 << 63) != 0 {
                return Err(WsError::Protocol(
                    "payload length MSB set".to_string(),
                ));
            }
            if raw <= u16::MAX as u64 {
                return Err(WsError::Protocol(
                    "non-minimal length encoding".to_string(),
                ));
            }
            // Compare in u64 so a huge declared length is
            // rejected here, never cast/allocated first.
            if raw > max_payload as u64 {
                return Err(WsError::TooLarge);
            }
            (raw as usize, 10)
        }
        n => (n, 2),
    };
    let is_control = opcode >= OP_CLOSE;
    if is_control {
        if !fin {
            return Err(WsError::Protocol(
                "fragmented control frame".to_string(),
            ));
        }
        if payload_len > 125 {
            return Err(WsError::Protocol(
                "control frame payload over 125 bytes".to_string(),
            ));
        }
    }
    if payload_len > max_payload {
        return Err(WsError::TooLarge);
    }
    let mask_at = header_len;
    let payload_at = header_len + 4;
    let total = payload_at + payload_len;
    if buf.len() < total {
        return Ok(None);
    }
    let mask = &buf[mask_at..mask_at + 4];
    let mut payload = Vec::with_capacity(payload_len);
    for (i, byte) in buf[payload_at..total].iter().enumerate() {
        payload.push(byte ^ mask[i % 4]);
    }
    if opcode == OP_CLOSE {
        validate_close_payload(&payload)?;
    }
    Ok(Some((
        Frame {
            fin,
            opcode,
            payload,
        },
        total,
    )))
}

fn validate_close_payload(payload: &[u8]) -> Result<(), WsError> {
    if payload.len() == 1 {
        return Err(WsError::Protocol(
            "close frame with 1-byte payload".to_string(),
        ));
    }
    if payload.len() >= 2 {
        let code = u16::from_be_bytes([payload[0], payload[1]]);
        let valid = (1000..=1014).contains(&code)
            && !matches!(code, 1004 | 1005 | 1006)
            || (3000..=4999).contains(&code);
        if !valid {
            return Err(WsError::Protocol(format!(
                "invalid close code {code}"
            )));
        }
        if std::str::from_utf8(&payload[2..]).is_err() {
            return Err(WsError::InvalidUtf8);
        }
    }
    Ok(())
}

/// Reassembles fragmented data messages; control frames pass
/// through immediately (they may interleave fragments).
pub struct MessageAssembler {
    frag_opcode: Option<u8>,
    frag_data: Vec<u8>,
    max_message: usize,
}

pub enum Assembled {
    Message(u8, Vec<u8>),
    Control(Frame),
}

impl MessageAssembler {
    pub fn new(max_message: usize) -> Self {
        Self {
            frag_opcode: None,
            frag_data: Vec::new(),
            max_message,
        }
    }

    pub fn push(&mut self, frame: Frame) -> Result<Option<Assembled>, WsError> {
        if frame.opcode >= OP_CLOSE {
            return Ok(Some(Assembled::Control(frame)));
        }
        match frame.opcode {
            OP_TEXT | OP_BINARY => {
                if self.frag_opcode.is_some() {
                    return Err(WsError::Protocol(
                        "new data frame during fragmented message".to_string(),
                    ));
                }
                if frame.payload.len() > self.max_message {
                    return Err(WsError::TooLarge);
                }
                if frame.fin {
                    Self::finish(frame.opcode, frame.payload)
                        .map(Some)
                } else {
                    self.frag_opcode = Some(frame.opcode);
                    self.frag_data = frame.payload;
                    Ok(None)
                }
            }
            OP_CONTINUATION => {
                let opcode = self.frag_opcode.ok_or_else(|| {
                    WsError::Protocol(
                        "continuation without fragmented message".to_string(),
                    )
                })?;
                if self.frag_data.len() + frame.payload.len() > self.max_message {
                    return Err(WsError::TooLarge);
                }
                self.frag_data.extend_from_slice(&frame.payload);
                if frame.fin {
                    let data = std::mem::take(&mut self.frag_data);
                    self.frag_opcode = None;
                    Self::finish(opcode, data).map(Some)
                } else {
                    Ok(None)
                }
            }
            _ => unreachable!("parse_frame rejects unknown opcodes"),
        }
    }

    fn finish(opcode: u8, data: Vec<u8>) -> Result<Assembled, WsError> {
        if opcode == OP_TEXT && std::str::from_utf8(&data).is_err() {
            return Err(WsError::InvalidUtf8);
        }
        Ok(Assembled::Message(opcode, data))
    }
}

/// Encode one server frame (never masked, RFC 6455 §5.1).
pub fn encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x80 | opcode);
    match payload.len() {
        n if n < 126 => out.push(n as u8),
        n if n <= u16::MAX as usize => {
            out.push(126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

fn close_frame(code: u16, reason: &str) -> Vec<u8> {
    let mut payload = code.to_be_bytes().to_vec();
    // Control payload cap is 125 bytes total.
    let reason = &reason.as_bytes()[..reason.len().min(123)];
    payload.extend_from_slice(reason);
    encode_frame(OP_CLOSE, &payload)
}

/// Run one upgraded session until close/error/shutdown.
/// `tip_rx` is the shared latest-tip watch channel; `since`
/// is the height the client already has (initial event is
/// marked changed only when the tip is already past it).
pub async fn run_ws_session<S>(
    stream: S,
    mut tip_rx: watch::Receiver<Option<TipEvent>>,
    mut shutdown_rx: watch::Receiver<bool>,
    cfg: WsConfig,
    since: Option<u128>,
) -> WsSessionEnd
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(stream);

    macro_rules! send {
        ($bytes:expr) => {
            match tokio::time::timeout(cfg.write_timeout, writer.write_all(&$bytes)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return WsSessionEnd::IoError,
                // Slow consumer: disconnect rather than buffer.
                Err(_) => return WsSessionEnd::SlowConsumer,
            }
        };
    }
    macro_rules! send_best_effort {
        ($bytes:expr) => {
            let _ = tokio::time::timeout(
                Duration::from_millis(500),
                writer.write_all(&$bytes),
            )
            .await;
        };
    }

    // Initial tip snapshot.
    let initial = tip_rx.borrow_and_update().clone();
    let mut last_sent: Option<TipEvent> = None;
    if let Some(tip) = &initial {
        let changed = match (since, tip.height) {
            (Some(s), Some(h)) => h > s,
            _ => false,
        };
        send!(encode_frame(OP_TEXT, tip.to_json(changed).as_bytes()));
        last_sent = Some(tip.clone());
    }
    if *shutdown_rx.borrow() {
        send_best_effort!(close_frame(CLOSE_GOING_AWAY, "server shutting down"));
        return WsSessionEnd::Shutdown;
    }

    let mut assembler = MessageAssembler::new(cfg.max_payload);
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut last_activity = tokio::time::Instant::now();
    let mut ping_ticker = tokio::time::interval(cfg.ping_interval);
    ping_ticker.tick().await; // consume immediate first tick

    loop {
        let idle_deadline = last_activity + cfg.idle_timeout;
        tokio::select! {
            read = reader.read(&mut chunk) => {
                let n = match read {
                    Ok(0) => return WsSessionEnd::IoError,
                    Ok(n) => n,
                    Err(_) => return WsSessionEnd::IoError,
                };
                buf.extend_from_slice(&chunk[..n]);
                // A buffer that can never complete a legal
                // frame (header + mask + max payload) means
                // the peer is flooding; cut it off instead of
                // growing without bound.
                if buf.len() > cfg.max_payload + 14 {
                    // It may still hold several complete small
                    // frames; drain those first below, then
                    // re-check. Only fail if still oversized
                    // with no complete frame consumed.
                    match parse_frame(&buf, cfg.max_payload) {
                        Ok(Some(_)) => {}
                        Ok(None) => {
                            send_best_effort!(close_frame(CLOSE_TOO_LARGE, "frame too large"));
                            return WsSessionEnd::TooLarge;
                        }
                        Err(e) => {
                            send_best_effort!(close_frame(e.close_code(), "protocol error"));
                            return match e {
                                WsError::TooLarge => WsSessionEnd::TooLarge,
                                WsError::InvalidUtf8 => WsSessionEnd::InvalidUtf8,
                                WsError::Protocol(m) => WsSessionEnd::ProtocolError(m),
                            };
                        }
                    }
                }
                loop {
                    let parsed = match parse_frame(&buf, cfg.max_payload) {
                        Ok(Some(v)) => v,
                        Ok(None) => break,
                        Err(e) => {
                            send_best_effort!(close_frame(e.close_code(), "protocol error"));
                            return match e {
                                WsError::TooLarge => WsSessionEnd::TooLarge,
                                WsError::InvalidUtf8 => WsSessionEnd::InvalidUtf8,
                                WsError::Protocol(m) => WsSessionEnd::ProtocolError(m),
                            };
                        }
                    };
                    let (frame, consumed) = parsed;
                    buf.drain(..consumed);
                    last_activity = tokio::time::Instant::now();
                    match assembler.push(frame) {
                        Ok(Some(Assembled::Control(f))) => match f.opcode {
                            OP_PING => send!(encode_frame(OP_PONG, &f.payload)),
                            OP_PONG => {}
                            OP_CLOSE => {
                                // Echo the close (same code when
                                // present), then end cleanly.
                                let reply = if f.payload.len() >= 2 {
                                    encode_frame(OP_CLOSE, &f.payload)
                                } else {
                                    close_frame(CLOSE_NORMAL, "")
                                };
                                send_best_effort!(reply);
                                return WsSessionEnd::ClientClose;
                            }
                            _ => unreachable!(),
                        },
                        // Read-only stream: client data messages
                        // are validated (size/UTF-8) then ignored.
                        Ok(Some(Assembled::Message(_, _))) => {}
                        Ok(None) => {}
                        Err(e) => {
                            send_best_effort!(close_frame(e.close_code(), "protocol error"));
                            return match e {
                                WsError::TooLarge => WsSessionEnd::TooLarge,
                                WsError::InvalidUtf8 => WsSessionEnd::InvalidUtf8,
                                WsError::Protocol(m) => WsSessionEnd::ProtocolError(m),
                            };
                        }
                    }
                }
            }
            changed = tip_rx.changed() => {
                if changed.is_err() {
                    send_best_effort!(close_frame(CLOSE_GOING_AWAY, "tip source closed"));
                    return WsSessionEnd::TipSourceClosed;
                }
                // watch retains only the latest value: a lagging
                // session resyncs to the newest tip, no queue.
                let tip = tip_rx.borrow_and_update().clone();
                if let Some(tip) = tip {
                    if last_sent.as_ref() != Some(&tip) {
                        send!(encode_frame(OP_TEXT, tip.to_json(true).as_bytes()));
                        last_sent = Some(tip);
                    }
                }
            }
            _ = ping_ticker.tick() => {
                send!(encode_frame(OP_PING, b"nusa"));
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                send_best_effort!(close_frame(CLOSE_IDLE, "idle timeout"));
                return WsSessionEnd::IdleTimeout;
            }
            res = shutdown_rx.changed() => {
                if res.is_ok() && *shutdown_rx.borrow() {
                    send_best_effort!(close_frame(CLOSE_GOING_AWAY, "server shutting down"));
                    return WsSessionEnd::Shutdown;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn good_headers() -> HashMap<String, String> {
        headers(&[
            ("upgrade", "websocket"),
            ("connection", "keep-alive, Upgrade"),
            ("sec-websocket-version", "13"),
            // RFC 6455 §1.3 example key.
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ])
    }

    /// Encode a masked client frame the way a browser would.
    fn client_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let mut out = vec![(if fin { 0x80 } else { 0 }) | opcode];
        match payload.len() {
            n if n < 126 => out.push(0x80 | n as u8),
            n if n <= u16::MAX as usize => {
                out.push(0x80 | 126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(0x80 | 127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        out.extend_from_slice(&mask);
        out.extend(
            payload
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ mask[i % 4]),
        );
        out
    }

    #[test]
    fn batch61_handshake_accept_rfc6455_example() {
        // RFC 6455 §1.3 worked example.
        assert_eq!(
            websocket_accept("dGhlIHNhbXBsZSBub25jZQ==").as_deref(),
            Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        );
        assert_eq!(websocket_accept("not-base64!!"), None);
        // Valid base64 but not 16 bytes.
        assert_eq!(websocket_accept("aGk="), None);
        let accept = validate_handshake("GET", &good_headers()).unwrap();
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn batch61_handshake_rejections() {
        assert_eq!(
            validate_handshake("POST", &good_headers()).unwrap_err().0,
            405
        );
        let mut h = good_headers();
        h.remove("upgrade");
        assert_eq!(validate_handshake("GET", &h).unwrap_err().0, 400);
        let mut h = good_headers();
        h.insert("connection".into(), "keep-alive".into());
        assert_eq!(validate_handshake("GET", &h).unwrap_err().0, 400);
        let mut h = good_headers();
        h.insert("sec-websocket-version".into(), "12".into());
        assert_eq!(validate_handshake("GET", &h).unwrap_err().0, 400);
        let mut h = good_headers();
        h.insert("sec-websocket-key".into(), "aGk=".into());
        assert_eq!(validate_handshake("GET", &h).unwrap_err().0, 400);
        assert!(!is_upgrade_request(&headers(&[])));
        assert!(is_upgrade_request(&good_headers()));
    }

    #[test]
    fn batch61_ws_auth_and_origin() {
        // No key configured: open, same as /events/poll.
        assert!(ws_authorized(None, None, ""));
        // Key configured: header or query token, constant-time.
        assert!(ws_authorized(Some("s3cret"), Some("s3cret"), ""));
        assert!(ws_authorized(Some("s3cret"), None, "api_key=s3cret"));
        assert!(ws_authorized(
            Some("a b"),
            None,
            "since=5&api_key=a%20b"
        ));
        assert!(!ws_authorized(Some("s3cret"), None, ""));
        assert!(!ws_authorized(Some("s3cret"), Some("wrong"), ""));
        assert!(!ws_authorized(
            Some("s3cret"),
            None,
            "api_key=s3cretx"
        ));
        // Origin: absent or unconfigured allowlist passes;
        // configured allowlist rejects foreign origins.
        assert!(ws_origin_allowed(None, &["https://a.example".into()]));
        assert!(ws_origin_allowed(Some("https://evil.example"), &[]));
        assert!(ws_origin_allowed(
            Some("https://a.example"),
            &["https://a.example".into()]
        ));
        assert!(!ws_origin_allowed(
            Some("https://evil.example"),
            &["https://a.example".into()]
        ));
    }

    #[test]
    fn batch61_frame_parser_hostile_cases() {
        let max = 1024;
        // Unmasked client frame: rejected.
        let mut unmasked = client_frame(true, OP_TEXT, b"hi");
        unmasked[1] &= 0x7F;
        assert!(matches!(
            parse_frame(&unmasked, max),
            Err(WsError::Protocol(_))
        ));
        // Unknown opcode.
        assert!(matches!(
            parse_frame(&client_frame(true, 0x3, b"hi"), max),
            Err(WsError::Protocol(_))
        ));
        // RSV bit set.
        let mut rsv = client_frame(true, OP_TEXT, b"hi");
        rsv[0] |= 0x40;
        assert!(matches!(
            parse_frame(&rsv, max),
            Err(WsError::Protocol(_))
        ));
        // Fragmented control frame.
        assert!(matches!(
            parse_frame(&client_frame(false, OP_PING, b"x"), max),
            Err(WsError::Protocol(_))
        ));
        // Control payload over 125.
        assert!(matches!(
            parse_frame(&client_frame(true, OP_PING, &[0u8; 126]), max),
            Err(WsError::Protocol(_))
        ));
        // Oversized declared payload rejected from the header
        // alone (body never sent): 127-length form.
        let mut huge = vec![0x81, 0xFF];
        huge.extend_from_slice(&(1u64 << 40).to_be_bytes());
        assert_eq!(parse_frame(&huge, max), Err(WsError::TooLarge));
        // Oversized via 126-length form, header only.
        let mut big = vec![0x82, 0xFE];
        big.extend_from_slice(&2048u16.to_be_bytes());
        assert_eq!(parse_frame(&big, max), Err(WsError::TooLarge));
        // Non-minimal length encodings.
        let mut nonminimal = vec![0x81, 0xFE, 0, 100];
        nonminimal.extend_from_slice(&[0; 4]);
        assert!(matches!(
            parse_frame(&nonminimal, max),
            Err(WsError::Protocol(_))
        ));
        // Length MSB set.
        let mut msb = vec![0x81, 0xFF];
        msb.extend_from_slice(&(1u64 << 63).to_be_bytes());
        assert!(matches!(
            parse_frame(&msb, max),
            Err(WsError::Protocol(_))
        ));
        // Invalid close code / 1-byte close payload.
        assert!(matches!(
            parse_frame(
                &client_frame(true, OP_CLOSE, &1005u16.to_be_bytes()),
                max
            ),
            Err(WsError::Protocol(_))
        ));
        assert!(matches!(
            parse_frame(&client_frame(true, OP_CLOSE, &[3]), max),
            Err(WsError::Protocol(_))
        ));
        // Incomplete frame waits for more bytes.
        let full = client_frame(true, OP_TEXT, b"hello");
        assert_eq!(parse_frame(&full[..3], max), Ok(None));
        let (frame, consumed) = parse_frame(&full, max).unwrap().unwrap();
        assert_eq!(consumed, full.len());
        assert_eq!(frame.payload, b"hello");
    }

    #[test]
    fn batch61_assembler_fragmentation_and_utf8() {
        let mut asm = MessageAssembler::new(1024);
        // Fragmented text with interleaved ping.
        assert!(asm
            .push(Frame {
                fin: false,
                opcode: OP_TEXT,
                payload: b"hel".to_vec()
            })
            .unwrap()
            .is_none());
        assert!(matches!(
            asm.push(Frame {
                fin: true,
                opcode: OP_PING,
                payload: b"x".to_vec()
            })
            .unwrap(),
            Some(Assembled::Control(_))
        ));
        match asm
            .push(Frame {
                fin: true,
                opcode: OP_CONTINUATION,
                payload: b"lo".to_vec(),
            })
            .unwrap()
        {
            Some(Assembled::Message(op, data)) => {
                assert_eq!(op, OP_TEXT);
                assert_eq!(data, b"hello");
            }
            _ => panic!("expected reassembled message"),
        }
        // Continuation without a fragment.
        assert!(matches!(
            asm.push(Frame {
                fin: true,
                opcode: OP_CONTINUATION,
                payload: b"x".to_vec()
            }),
            Err(WsError::Protocol(_))
        ));
        // Invalid UTF-8 text.
        assert_eq!(
            asm.push(Frame {
                fin: true,
                opcode: OP_TEXT,
                payload: vec![0xFF, 0xFE],
            })
            .err(),
            Some(WsError::InvalidUtf8)
        );
        // Fragmented message over the total cap.
        let mut small = MessageAssembler::new(4);
        small
            .push(Frame {
                fin: false,
                opcode: OP_BINARY,
                payload: vec![1, 2, 3],
            })
            .unwrap();
        assert_eq!(
            small
                .push(Frame {
                    fin: true,
                    opcode: OP_CONTINUATION,
                    payload: vec![4, 5],
                })
                .err(),
            Some(WsError::TooLarge)
        );
    }

    #[test]
    fn batch61_connection_limiter_cap() {
        let limiter = WsConnectionLimiter::new(2);
        let g1 = limiter.try_acquire().unwrap();
        let _g2 = limiter.try_acquire().unwrap();
        assert!(limiter.try_acquire().is_none());
        assert_eq!(limiter.active(), 2);
        drop(g1);
        assert!(limiter.try_acquire().is_some());
    }

    fn test_cfg() -> WsConfig {
        WsConfig {
            max_payload: 1024,
            ping_interval: Duration::from_millis(40),
            idle_timeout: Duration::from_millis(500),
            write_timeout: Duration::from_millis(200),
        }
    }

    /// Read one server frame from the client side of a duplex.
    async fn read_server_frame(
        client: &mut tokio::io::DuplexStream,
    ) -> (u8, Vec<u8>) {
        let mut head = [0u8; 2];
        client.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0] & 0x80, 0x80, "server frame must be FIN");
        assert_eq!(head[1] & 0x80, 0, "server frame must be unmasked");
        let len = match head[1] & 0x7F {
            126 => {
                let mut b = [0u8; 2];
                client.read_exact(&mut b).await.unwrap();
                u16::from_be_bytes(b) as usize
            }
            127 => {
                let mut b = [0u8; 8];
                client.read_exact(&mut b).await.unwrap();
                u64::from_be_bytes(b) as usize
            }
            n => n as usize,
        };
        let mut payload = vec![0u8; len];
        client.read_exact(&mut payload).await.unwrap();
        (head[0] & 0x0F, payload)
    }

    #[tokio::test]
    async fn batch61_session_tip_events_ping_pong_close() {
        let (tip_tx, tip_rx) = watch::channel(Some(TipEvent {
            height: Some(10),
            hash: Some("hash10".to_string()),
        }));
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (mut client, server) = tokio::io::duplex(8192);
        let session = tokio::spawn(run_ws_session(
            server,
            tip_rx,
            shutdown_rx,
            test_cfg(),
            Some(10),
        ));

        // Initial snapshot, not "changed" (client already at 10).
        let (op, payload) = read_server_frame(&mut client).await;
        assert_eq!(op, OP_TEXT);
        let v: serde_json::Value =
            serde_json::from_slice(&payload).unwrap();
        assert_eq!(v["type"], "tip");
        assert_eq!(v["height"], "10");
        assert_eq!(v["changed"], false);

        // New tip is pushed without any client request.
        tip_tx.send_replace(Some(TipEvent {
            height: Some(11),
            hash: Some("hash11".to_string()),
        }));
        let (op, payload) = read_server_frame(&mut client).await;
        assert_eq!(op, OP_TEXT);
        let v: serde_json::Value =
            serde_json::from_slice(&payload).unwrap();
        assert_eq!(v["height"], "11");
        assert_eq!(v["hash"], "hash11");
        assert_eq!(v["changed"], true);

        // Client ping -> pong with identical payload. (A server
        // ping may interleave; skip frames until the pong.)
        client
            .write_all(&client_frame(true, OP_PING, b"abc"))
            .await
            .unwrap();
        loop {
            let (op, payload) = read_server_frame(&mut client).await;
            if op == OP_PONG {
                assert_eq!(payload, b"abc");
                break;
            }
            assert_eq!(op, OP_PING);
            // Answer server pings like a browser would.
            client
                .write_all(&client_frame(true, OP_PONG, &payload))
                .await
                .unwrap();
        }

        // Clean close handshake.
        client
            .write_all(&client_frame(
                true,
                OP_CLOSE,
                &CLOSE_NORMAL.to_be_bytes(),
            ))
            .await
            .unwrap();
        loop {
            let (op, payload) = read_server_frame(&mut client).await;
            if op == OP_CLOSE {
                assert_eq!(
                    u16::from_be_bytes([payload[0], payload[1]]),
                    CLOSE_NORMAL
                );
                break;
            }
        }
        assert_eq!(session.await.unwrap(), WsSessionEnd::ClientClose);
    }

    #[tokio::test]
    async fn batch61_session_rejects_unmasked_and_idle_and_shutdown() {
        // Unmasked client frame -> close 1002 + ProtocolError.
        let (_tip_tx, tip_rx) = watch::channel(None::<TipEvent>);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let (mut client, server) = tokio::io::duplex(8192);
        let session =
            tokio::spawn(run_ws_session(server, tip_rx, sd_rx, test_cfg(), None));
        let mut bad = client_frame(true, OP_TEXT, b"hi");
        bad[1] &= 0x7F;
        client.write_all(&bad).await.unwrap();
        let (op, payload) = read_server_frame(&mut client).await;
        assert_eq!(op, OP_CLOSE);
        assert_eq!(
            u16::from_be_bytes([payload[0], payload[1]]),
            CLOSE_PROTOCOL
        );
        assert!(matches!(
            session.await.unwrap(),
            WsSessionEnd::ProtocolError(_)
        ));

        // Idle client (never answers pings) is disconnected.
        let (_tip_tx, tip_rx) = watch::channel(None::<TipEvent>);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let (_client, server) = tokio::io::duplex(8192);
        let mut cfg = test_cfg();
        cfg.idle_timeout = Duration::from_millis(120);
        let end = tokio::time::timeout(
            Duration::from_secs(5),
            run_ws_session(server, tip_rx, sd_rx, cfg, None),
        )
        .await
        .unwrap();
        assert_eq!(end, WsSessionEnd::IdleTimeout);

        // Shutdown signal closes cleanly with 1001.
        let (_tip_tx, tip_rx) = watch::channel(None::<TipEvent>);
        let (sd_tx, sd_rx) = watch::channel(false);
        let (mut client, server) = tokio::io::duplex(8192);
        let session =
            tokio::spawn(run_ws_session(server, tip_rx, sd_rx, test_cfg(), None));
        sd_tx.send_replace(true);
        let (op, payload) = read_server_frame(&mut client).await;
        assert_eq!(op, OP_CLOSE);
        assert_eq!(
            u16::from_be_bytes([payload[0], payload[1]]),
            CLOSE_GOING_AWAY
        );
        assert_eq!(session.await.unwrap(), WsSessionEnd::Shutdown);
    }

    #[tokio::test]
    async fn batch61_session_slow_consumer_disconnected() {
        // Tiny duplex buffer + a client that never reads: the
        // tip write blocks and the write timeout cuts it off.
        let (tip_tx, tip_rx) = watch::channel(None::<TipEvent>);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let (_client, server) = tokio::io::duplex(64);
        let mut cfg = test_cfg();
        cfg.write_timeout = Duration::from_millis(100);
        cfg.ping_interval = Duration::from_secs(60);
        cfg.idle_timeout = Duration::from_secs(60);
        let session =
            tokio::spawn(run_ws_session(server, tip_rx, sd_rx, cfg, None));
        // Each event is ~90 bytes; the 64-byte buffer fills on
        // the first, so a later write must time out. Send a
        // few heights with pauses so each is attempted.
        for h in 1..=5u128 {
            tip_tx.send_replace(Some(TipEvent {
                height: Some(h),
                hash: Some("x".repeat(64)),
            }));
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let end = tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(end, WsSessionEnd::SlowConsumer);
    }
}
