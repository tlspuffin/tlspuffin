//! The wire tap: what each PUT agent was delivered and what it emitted, in its own order.
//!
//! `CAgent` records every byte delivered
//! to its PUT (`add_to_inbound`, only what the harness accepted) and every byte the PUT emits (read
//! from the harness at the end of each `progress`, after a `WireEvent::Tick`, or when the trace
//! takes it) into one `WireLog` per agent session. The log is the PUT's own view
//! of the wire, independent of the library, and is read by the wire oracle (`crate::wire_oracle`)
//! and the tests. It also records the library's key derivations (`CAgent` takes them from the
//! harness's key log after every progress), so that `crate::wire_crypto` can decrypt the sealed
//! traffic.
//!
//! Each direction is framed by the tap itself:
//! - identification lines (RFC 4253 §4.2) until the one starting "SSH-";
//! - then cleartext binary packets (§6), each with its sequence number (§6.4), up to and including
//!   the direction's first SSH_MSG_NEWKEYS (§7.3) that can take effect: an inbound NEWKEYS before
//!   any key-exchange method message of its direction (RFC 4250 §4.1.2, numbers 30 to 49) after its
//!   KEXINIT cannot, since the PUT has no keys to switch to yet (OpenSSH answers it, and a method
//!   message before the KEXINIT, with UNIMPLEMENTED and goes on in the clear): it is a cleartext
//!   packet like any other. Nor does the packet after a KEXINIT whose guess is wrong (RFC 4253
//!   §7.1: `first_kex_packet_follows`, the two sides preferring other KEX or host-key algorithms),
//!   which the PUT must ignore;
//! - everything after that is kept raw, as [`WireEvent::Sealed`] chunks, for `wire_crypto`.
//!
//! The log reaches the policy and the tests as a claim of its own type (`SshClaim::wire`,
//! `id() = TypeShape::of::<WireTap>()`), which the differential leaves out
//! (`differential_fuzzing_claims_blacklist`).

use std::cell::{Ref, RefCell};
use std::collections::HashMap;
use std::fmt;
use std::rc::Rc;

use puffin::error::Error;
use puffin::protocol::{Extractable, ProtocolTypes};
use puffin::trace::{Knowledge, Source};
use puffin::{codec, dummy_codec, dummy_extract_knowledge};

use crate::protocol::SshProtocolTypes;
use crate::wire_auth::{verify, SigCheck};

/// SSH_MSG_KEXINIT and SSH_MSG_NEWKEYS (RFC 4253 §12).
const KEXINIT: u8 = 20;
const NEWKEYS: u8 = 21;

/// The key-exchange method messages (RFC 4250 §4.1.2): a party has keys to switch to at a NEWKEYS
/// only after those of the exchange (ECDH_INIT, ECDH_REPLY, the group exchange's).
pub const KEX_METHOD_MESSAGES: std::ops::RangeInclusive<u8> = 30..=49;
/// The longest identification line the tap waits for (RFC 4253 §4.2 allows 255 bytes with CR LF;
/// lines before it are bounded the same way here).
const MAX_LINE: usize = 1024;
/// The largest packet_length the tap frames. RFC 4253 §6.1 requires 35000-byte packets and allows
/// larger ones; anything above this is treated as a malformed stream.
const MAX_PACKET: usize = 256 * 1024;

/// What the cleartext framer frames. RFC 4253 §6
/// asks for a packet of at least 16 bytes (a packet_length of 12), a multiple of 8 bytes, with at
/// least four bytes of padding. libssh accepts less. A tap that refuses such a packet loses the
/// rest of the direction, so the tap frames it, down to a packet_length of 4 and any padding
/// that leaves a message number, and
/// records how it was framed ([`Frame`]). FR2 (`crate::wire_oracle`) reports a PUT that accepts or
/// sends a packet below RFC 4253 §6's bounds, and the oracle goes on judging what follows it.
const MIN_PACKET_LENGTH: usize = 4;

/// How a binary packet was framed (RFC 4253 §6), cleartext or sealed: what FR2 judges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    /// packet_length: the padding_length byte, the payload and the padding.
    pub length: u32,
    pub padding: u8,
    /// The block size the packet aligns to: the cipher's block size or 8, whichever is larger
    /// (§6).
    pub block: u8,
    /// The 4-byte packet_length is outside the alignment: an AEAD cipher (`aes*-gcm@openssh.com`,
    /// RFC 5647 §7.2; `chacha20-poly1305@openssh.com`) or an encrypt-then-MAC mode, whose length
    /// is not encrypted with the rest (OpenSSH's `aadlen`). Otherwise the whole packet aligns
    /// (§6).
    pub length_outside: bool,
    /// The cipher that sealed it, `None` in cleartext.
    pub cipher: Option<&'static str>,
}

impl Frame {
    /// A cleartext packet: 8-byte blocks, the whole packet aligned.
    pub fn cleartext(length: u32, padding: u8) -> Self {
        Self {
            length,
            padding,
            block: 8,
            length_outside: false,
            cipher: None,
        }
    }

    /// How the packet breaks RFC 4253 §6's lower bounds, in a fixed order (which acknowledgment
    /// rows name): its size, its alignment, its padding, an empty payload. `None` within them. A
    /// payload holds at least its message number (RFC 4253 §6): the cleartext framer leaves an
    /// empty one unframed (FR1), a sealed one is framed and reported here.
    ///
    /// The minimum size (16 bytes, or the block size) applies where the length is aligned with the
    /// rest. Where it is outside the alignment (AEAD, encrypt-then-MAC) the aligned packet_length
    /// and the padding of four bound it: OpenSSH sends a 1-byte payload under ChaCha20-Poly1305
    /// with a packet_length of 8, 12 bytes with the length, and reads a packet_length from 5
    /// (`packet.c`); libssh 0.12.2 does the same (an honest USERAUTH_SUCCESS).
    pub fn faults(&self) -> Option<String> {
        let block = usize::from(self.block.max(8));
        let total = 4 + self.length as usize;
        let min = block.max(16);
        let mut faults = Vec::new();
        if !self.length_outside && total < min {
            faults.push(format!("under {min} bytes"));
        }
        match self.length_outside {
            false if total % block != 0 => faults.push(format!("not a multiple of {block} bytes")),
            true if self.length as usize % block != 0 => {
                faults.push(format!("its packet_length not a multiple of {block}"))
            }
            _ => {}
        }
        if self.padding < 4 {
            faults.push("with padding under 4".to_string());
        }
        if self.length as usize <= usize::from(self.padding) + 1 {
            faults.push("with an empty payload".to_string());
        }
        (!faults.is_empty()).then(|| faults.join(", "))
    }

    /// "a cleartext packet" or "a packet sealed with `<cipher>`".
    pub fn kind(&self) -> String {
        match self.cipher {
            None => "a cleartext packet".to_string(),
            Some(c) => format!("a packet sealed with {c}"),
        }
    }

    /// The packet and how it breaks the bounds, if it does: "a cleartext packet under 16 bytes,
    /// with padding under 4 (packet_length 4, padding_length 0; RFC 4253 §6)".
    pub fn below_bounds(&self) -> Option<String> {
        self.faults().map(|f| {
            format!(
                "{} {f} (packet_length {}, padding_length {}; RFC 4253 §6)",
                self.kind(),
                self.length,
                self.padding
            )
        })
    }
}

/// The name of the SSH message number `t` (RFC 4250 §4.1), without its `SSH_MSG_` prefix; `None`
/// for a number without one here. 60 and 61 are named after keyboard-interactive (RFC 4256); 60 is
/// also publickey's PK_OK.
pub fn message_name(t: u8) -> Option<&'static str> {
    Some(match t {
        1 => "DISCONNECT",
        2 => "IGNORE",
        3 => "UNIMPLEMENTED",
        4 => "DEBUG",
        5 => "SERVICE_REQUEST",
        6 => "SERVICE_ACCEPT",
        7 => "EXT_INFO",
        20 => "KEXINIT",
        21 => "NEWKEYS",
        30 => "KEX_ECDH_INIT",
        31 => "KEX_ECDH_REPLY",
        50 => "USERAUTH_REQUEST",
        51 => "USERAUTH_FAILURE",
        52 => "USERAUTH_SUCCESS",
        53 => "USERAUTH_BANNER",
        60 => "USERAUTH_INFO_REQUEST",
        61 => "USERAUTH_INFO_RESPONSE",
        80 => "GLOBAL_REQUEST",
        81 => "REQUEST_SUCCESS",
        82 => "REQUEST_FAILURE",
        90 => "CHANNEL_OPEN",
        91 => "CHANNEL_OPEN_CONFIRMATION",
        92 => "CHANNEL_OPEN_FAILURE",
        93 => "CHANNEL_WINDOW_ADJUST",
        94 => "CHANNEL_DATA",
        95 => "CHANNEL_EXTENDED_DATA",
        96 => "CHANNEL_EOF",
        97 => "CHANNEL_CLOSE",
        98 => "CHANNEL_REQUEST",
        99 => "CHANNEL_SUCCESS",
        100 => "CHANNEL_FAILURE",
        _ => return None,
    })
}

/// Which way the bytes went, seen from the PUT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    /// Delivered to the PUT by the trace.
    In,
    /// Emitted by the PUT.
    Out,
}

/// The PUT's role in the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

impl Role {
    /// Whether the PUT's `dir` is the client-to-server direction.
    pub fn is_c2s(self, dir: Dir) -> bool {
        matches!(
            (self, dir),
            (Role::Client, Dir::Out) | (Role::Server, Dir::In)
        )
    }
}

/// One key derivation of the PUT's library, as its KDF saw it (RFC 4253 §7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRecord {
    /// The shared secret K exactly as the KDF hashes it: an SSH mpint or string, with its length.
    pub k: Vec<u8>,
    /// The exchange hash H of this key exchange.
    pub h: Vec<u8>,
    /// The session id (the H of the first key exchange).
    pub session_id: Vec<u8>,
}

impl KeyRecord {
    /// Parse a harness key-log record: three fields, each a big-endian uint32 length and its bytes.
    pub fn parse(mut rec: &[u8]) -> Option<Self> {
        let mut field = || -> Option<Vec<u8>> {
            let len = u32::from_be_bytes(rec.get(..4)?.try_into().ok()?) as usize;
            let bytes = rec.get(4..4usize.checked_add(len)?)?.to_vec();
            rec = &rec[4 + len..];
            Some(bytes)
        };
        let (k, h, session_id) = (field()?, field()?, field()?);
        rec.is_empty().then_some(Self { k, h, session_id })
    }
}

/// One event of an agent's wire log, in the order the agent saw it.
#[derive(Debug, Clone, PartialEq)]
pub enum WireEvent {
    /// An identification string (RFC 4253 §4.2), or a line before it.
    Banner { dir: Dir, line: Vec<u8> },
    /// A cleartext binary packet (before its direction's first NEWKEYS, which is the last one):
    /// its sequence number, its payload (the message number first) and its padding_length (the
    /// packet_length is one more than the payload and the padding: [`WireEvent::frame`]).
    Plain {
        dir: Dir,
        seq: u32,
        payload: Vec<u8>,
        padding: u8,
    },
    /// Bytes after their direction's first NEWKEYS: sealed, decrypted by `crate::wire_crypto`.
    Sealed { dir: Dir, bytes: Vec<u8> },
    /// Bytes the tap could not frame before NEWKEYS (a malformed stream): the direction stays
    /// unframed from there.
    Unframed { dir: Dir, bytes: Vec<u8> },
    /// The library derived keys: the index of the record in `WireLog::keys()`.
    Keys(usize),
    /// A progress tick of the PUT ended: what follows (until the next input) is the output of that
    /// tick, which may have answered any of the inputs delivered since the previous tick, in any
    /// order (`crate::wire_oracle` orders them).
    Tick,
    /// The PUT refused further input: its end of the connection is closed.
    Closed,
}

impl WireEvent {
    pub fn dir(&self) -> Option<Dir> {
        match self {
            WireEvent::Banner { dir, .. }
            | WireEvent::Plain { dir, .. }
            | WireEvent::Sealed { dir, .. }
            | WireEvent::Unframed { dir, .. } => Some(*dir),
            WireEvent::Keys(_) | WireEvent::Tick | WireEvent::Closed => None,
        }
    }

    /// How a cleartext packet was framed.
    pub fn frame(&self) -> Option<Frame> {
        match self {
            WireEvent::Plain {
                payload, padding, ..
            } => Some(Frame::cleartext(
                (1 + payload.len() + usize::from(*padding)) as u32,
                *padding,
            )),
            _ => None,
        }
    }

    /// The message number of a cleartext packet.
    pub fn msg_type(&self) -> Option<u8> {
        match self {
            WireEvent::Plain { payload, .. } => payload.first().copied(),
            _ => None,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Identification lines.
    #[default]
    Lines,
    /// Cleartext binary packets.
    Packets,
    /// After the direction's first NEWKEYS.
    Sealed,
    /// After a malformed prefix.
    Unframed,
}

/// The framing state of one direction.
#[derive(Default)]
struct DirState {
    phase: Phase,
    /// Bytes not yet framed.
    pending: Vec<u8>,
    /// The sequence number of the next packet (RFC 4253 §6.4).
    seq: u32,
    /// The direction's KEXINIT was framed.
    kexinit: bool,
    /// A key-exchange method message was framed after it ([`KEX_METHOD_MESSAGES`]).
    kex_method: bool,
    /// Inbound: the PUT's own first KEXINIT, to tell whether the peer's guess is wrong.
    own_kexinit: Option<crate::wire_crypto::Kexinit>,
    /// The next packet is the guessed packet of a wrong guess, which the PUT ignores (RFC 4253
    /// §7.1).
    ignore_next: bool,
}

impl DirState {
    fn feed(&mut self, dir: Dir, bytes: &[u8], events: &mut Vec<WireEvent>) {
        match self.phase {
            Phase::Sealed => {
                if !bytes.is_empty() {
                    events.push(WireEvent::Sealed {
                        dir,
                        bytes: bytes.to_vec(),
                    });
                }
                return;
            }
            Phase::Unframed => {
                if !bytes.is_empty() {
                    events.push(WireEvent::Unframed {
                        dir,
                        bytes: bytes.to_vec(),
                    });
                }
                return;
            }
            Phase::Lines | Phase::Packets => self.pending.extend_from_slice(bytes),
        }
        loop {
            match self.phase {
                Phase::Lines => match self.pending.iter().position(|&b| b == b'\n') {
                    Some(end) if end >= MAX_LINE => return self.unframe(dir, events),
                    Some(end) => {
                        let line: Vec<u8> = self.pending.drain(..=end).collect();
                        if line.starts_with(b"SSH-") {
                            self.phase = Phase::Packets;
                        }
                        events.push(WireEvent::Banner { dir, line });
                    }
                    None if self.pending.len() > MAX_LINE => return self.unframe(dir, events),
                    None => return,
                },
                Phase::Packets => {
                    let Some(len) = self.pending.get(..4) else {
                        return;
                    };
                    let packet_length = u32::from_be_bytes(len.try_into().unwrap()) as usize;
                    // a packet_length below RFC 4253 §6's minimum (a 16-byte packet: 12) is framed
                    // as long as the packet fills the 8-byte first block a PUT
                    // reads in the clear (§6), the frame then being the same
                    // however the PUT reads it: libssh accepts a packet_length
                    // of 4, and refusing it lost the whole direction (FR2 reports
                    // it: MIN_PACKET_LENGTH). Below 4 the first block reaches into the next packet:
                    // the tap cannot know which frame the PUT cuts
                    if !(MIN_PACKET_LENGTH..=MAX_PACKET).contains(&packet_length) {
                        return self.unframe(dir, events);
                    }
                    if self.pending.len() < 4 + packet_length {
                        return;
                    }
                    let padding = self.pending[4] as usize;
                    // a payload (its message number) is needed. A padding below RFC 4253 §6's
                    // minimum of four leaves the frame unambiguous: it is
                    // framed, as the sealed path does (`wire_crypto`), since
                    // libssh accepts it and refusing it lost the whole direction
                    // (FR2 reports it)
                    if padding + 2 > packet_length {
                        return self.unframe(dir, events);
                    }
                    let payload = self.pending[5..4 + packet_length - padding].to_vec();
                    self.pending.drain(..4 + packet_length);
                    let seq = self.seq;
                    self.seq = self.seq.wrapping_add(1);
                    // the guessed packet of a wrong guess: the PUT ignores it, whatever it is
                    let ignored = std::mem::take(&mut self.ignore_next);
                    match payload.first() {
                        Some(&KEXINIT) => {
                            if !self.kexinit && dir == Dir::In {
                                let peer = crate::wire_crypto::Kexinit::parse(&payload);
                                self.ignore_next = match (&peer, &self.own_kexinit) {
                                    (Some(p), Some(o)) => {
                                        p.first_kex_follows
                                            && (p.kex.first() != o.kex.first()
                                                || p.host_key.first() != o.host_key.first())
                                    }
                                    _ => false,
                                };
                            }
                            self.kexinit = true;
                        }
                        // one before the KEXINIT is out of order: the PUT does not act on it
                        Some(t) if !ignored && self.kexinit && KEX_METHOD_MESSAGES.contains(t) => {
                            self.kex_method = true
                        }
                        _ => {}
                    }
                    // the PUT's own NEWKEYS says it switched; one delivered to it before any
                    // key-exchange method message, or ignored as a wrong guess, cannot switch it
                    let newkeys = payload.first() == Some(&NEWKEYS)
                        && (dir == Dir::Out || (self.kex_method && !ignored));
                    events.push(WireEvent::Plain {
                        dir,
                        seq,
                        payload,
                        padding: padding as u8,
                    });
                    if newkeys {
                        self.phase = Phase::Sealed;
                        let rest = std::mem::take(&mut self.pending);
                        if !rest.is_empty() {
                            events.push(WireEvent::Sealed { dir, bytes: rest });
                        }
                        return;
                    }
                }
                Phase::Sealed | Phase::Unframed => return,
            }
        }
    }

    fn unframe(&mut self, dir: Dir, events: &mut Vec<WireEvent>) {
        self.phase = Phase::Unframed;
        let bytes = std::mem::take(&mut self.pending);
        events.push(WireEvent::Unframed { dir, bytes });
    }
}

/// The wire log of one agent session.
pub struct WireLog {
    role: Role,
    events: Vec<WireEvent>,
    keys: Vec<KeyRecord>,
    /// Key-log records the tap could not parse.
    bad_keys: usize,
    dir_in: DirState,
    dir_out: DirState,
    /// Events of the PUT's output so far.
    out_events: usize,
    closed: bool,
    /// The PUT was settled before each delivery (`crate::put::CAgent::settle`): it was waiting for
    /// the input, so it emitted a tick's output after reading the first message of the tick's
    /// input.
    settled: bool,
    /// The session was delivered in exact order (`crate::put::set_exact_order`): one byte at a
    /// time, settled before each, so each tick's output follows the tick's input.
    exact_order: bool,
    /// A client's pinned host key (its descriptor's `trusted_host`): the public-key
    /// blob it trusts, for HA2. `None` for a server, and in hand-built test logs.
    pin: Option<Vec<u8>>,
    /// Signature verifications already done on this log, keyed by the length-prefixed (key,
    /// signature, data): the oracle runs after every trace step.
    sig_cache: RefCell<HashMap<Vec<u8>, SigCheck>>,
    /// The last decryption of this log, with the event and key-record counts it saw.
    pub(crate) decrypt_cache: RefCell<Option<(usize, usize, Rc<crate::wire_crypto::Decrypted>)>>,
    /// The wire oracle's last report, with the output-event and key-record counts it saw.
    pub(crate) report_cache: RefCell<Option<(usize, usize, crate::wire_oracle::Report)>>,
}

impl WireLog {
    pub fn new(role: Role) -> Self {
        Self {
            role,
            events: Vec::new(),
            keys: Vec::new(),
            bad_keys: 0,
            dir_in: DirState::default(),
            dir_out: DirState::default(),
            out_events: 0,
            closed: false,
            settled: false,
            exact_order: false,
            pin: None,
            sig_cache: RefCell::new(HashMap::new()),
            decrypt_cache: RefCell::new(None),
            report_cache: RefCell::new(None),
        }
    }

    /// How many events of the PUT's output the log holds.
    pub fn output_events(&self) -> usize {
        self.out_events
    }

    /// `crate::wire_auth::verify`, remembered per log.
    pub fn verify_cached(&self, key_blob: &[u8], signature: &[u8], data: &[u8]) -> SigCheck {
        let mut key = Vec::with_capacity(12 + key_blob.len() + signature.len() + data.len());
        for part in [key_blob, signature, data] {
            key.extend_from_slice(&(part.len() as u32).to_be_bytes());
            key.extend_from_slice(part);
        }
        if let Some(check) = self.sig_cache.borrow().get(&key) {
            return *check;
        }
        let check = verify(key_blob, signature, data);
        self.sig_cache.borrow_mut().insert(key, check);
        check
    }

    pub fn role(&self) -> Role {
        self.role
    }

    /// Whether the PUT was settled before each delivery (see the field).
    pub fn settled(&self) -> bool {
        self.settled
    }

    /// Whether the session was delivered in exact order (`crate::put::set_exact_order`).
    pub fn exact_order(&self) -> bool {
        self.exact_order
    }

    /// Mark the session as settled before each delivery, and in exact order if `exact`, before
    /// anything is recorded.
    /// The client's pinned host key, if any (HA2).
    pub fn pin(&self) -> Option<&[u8]> {
        self.pin.as_deref()
    }

    /// Record the client's pinned host key (its public-key blob), before anything is recorded.
    pub fn set_pin(&mut self, blob: Vec<u8>) {
        self.pin = Some(blob);
    }

    pub fn mark_settled(&mut self, exact: bool) {
        debug_assert!(self.events.is_empty());
        self.settled = true;
        self.exact_order = exact;
    }

    /// Exact order stopped (`crate::put::MAX_EXACT_BYTES`): the PUT is still settled.
    pub(crate) fn lose_exact_order(&mut self) {
        self.exact_order = false;
    }

    /// The PUT did not settle before a delivery: from then on, neither mark holds.
    pub(crate) fn unsettle(&mut self) {
        self.settled = false;
        self.exact_order = false;
    }

    pub fn events(&self) -> &[WireEvent] {
        &self.events
    }

    /// The library's key derivations, in order.
    pub fn keys(&self) -> &[KeyRecord] {
        &self.keys
    }

    /// Key-log records that did not parse.
    pub fn bad_keys(&self) -> usize {
        self.bad_keys
    }

    /// Bytes the trace delivered to the PUT.
    pub fn record_inbound(&mut self, bytes: &[u8]) {
        if self.dir_in.own_kexinit.is_none() {
            // the PUT's first KEXINIT, if it sent one already: whether the peer's guess is wrong
            self.dir_in.own_kexinit = self.events.iter().find_map(|e| match e {
                WireEvent::Plain {
                    dir: Dir::Out,
                    payload,
                    ..
                } if payload.first() == Some(&KEXINIT) => {
                    crate::wire_crypto::Kexinit::parse(payload)
                }
                _ => None,
            });
        }
        self.dir_in.feed(Dir::In, bytes, &mut self.events);
    }

    /// Bytes the PUT emitted.
    pub fn record_outbound(&mut self, bytes: &[u8]) {
        let before = self.events.len();
        self.dir_out.feed(Dir::Out, bytes, &mut self.events);
        self.out_events += self.events.len() - before;
    }

    /// A record of the harness's key log.
    pub fn record_keys(&mut self, record: &[u8]) {
        match KeyRecord::parse(record) {
            Some(keys) => {
                self.events.push(WireEvent::Keys(self.keys.len()));
                self.keys.push(keys);
            }
            None => self.bad_keys += 1,
        }
    }

    /// A progress tick ended; its output follows.
    pub fn record_tick(&mut self) {
        self.events.push(WireEvent::Tick);
    }

    /// The PUT refused input (recorded once).
    pub fn record_closed(&mut self) {
        if !self.closed {
            self.closed = true;
            self.events.push(WireEvent::Closed);
        }
    }
}

/// A shared handle on an agent session's wire log: `CAgent` writes it, the claim list carries it.
#[derive(Clone)]
pub struct WireTap(Rc<RefCell<WireLog>>);

impl WireTap {
    pub fn new(role: Role) -> Self {
        Self(Rc::new(RefCell::new(WireLog::new(role))))
    }

    pub fn log(&self) -> Ref<'_, WireLog> {
        self.0.borrow()
    }

    /// A tap holding the hand-built log `log`: for tests of the policy.
    pub fn from_log(log: WireLog) -> Self {
        Self(Rc::new(RefCell::new(log)))
    }

    pub(crate) fn record(&self, f: impl FnOnce(&mut WireLog)) {
        f(&mut self.0.borrow_mut());
    }
}

impl fmt::Debug for WireTap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let log = self.0.borrow();
        write!(
            f,
            "WireTap({:?}, {} events, {} key records)",
            log.role,
            log.events.len(),
            log.keys.len()
        )
    }
}

impl PartialEq for WireTap {
    fn eq(&self, other: &Self) -> bool {
        if Rc::ptr_eq(&self.0, &other.0) {
            return true;
        }
        let (a, b) = (self.0.borrow(), other.0.borrow());
        a.role == b.role
            && a.settled == b.settled
            && a.exact_order == b.exact_order
            && a.pin == b.pin
            && a.events == b.events
            && a.keys == b.keys
            && a.bad_keys == b.bad_keys
    }
}

/// Never compared: the differential leaves wire claims out, and two stacks' wires differ by
/// construction (their own ephemeral keys).
impl comparable::Comparable for WireTap {
    type Change = ();
    type Desc = ();

    fn describe(&self) -> Self::Desc {}

    fn comparison(&self, _other: &Self) -> comparable::Changed<Self::Change> {
        comparable::Changed::Unchanged
    }
}

dummy_extract_knowledge!(SshProtocolTypes, WireTap);
dummy_codec!(SshProtocolTypes, WireTap);

/// A cleartext binary packet (RFC 4253 §6) with the given payload, for tests: within §6's bounds, a
/// multiple of 8 bytes with 4 to 11 bytes of padding.
#[cfg(test)]
pub(crate) fn test_packet(payload: &[u8]) -> Vec<u8> {
    let padding = 4 + (8 - (4 + 1 + payload.len() + 4) % 8) % 8;
    let mut out = ((1 + payload.len() + padding) as u32)
        .to_be_bytes()
        .to_vec();
    out.push(padding as u8);
    out.extend_from_slice(payload);
    out.extend(std::iter::repeat(0).take(padding));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn types(log: &WireLog, dir: Dir) -> Vec<u8> {
        log.events()
            .iter()
            .filter(|e| e.dir() == Some(dir))
            .filter_map(WireEvent::msg_type)
            .collect()
    }

    #[test]
    fn frames_lines_and_packets_split_anywhere() {
        let mut wire = b"a line first\r\nSSH-2.0-test\r\n".to_vec();
        wire.extend(test_packet(&[20, 1, 2, 3]));
        wire.extend(test_packet(&[30, 9]));
        for cut in 0..wire.len() {
            let mut log = WireLog::new(Role::Client);
            log.record_inbound(&wire[..cut]);
            log.record_inbound(&wire[cut..]);
            let banners = log
                .events()
                .iter()
                .filter(|e| matches!(e, WireEvent::Banner { dir: Dir::In, .. }))
                .count();
            assert_eq!(banners, 2, "cut {cut}");
            assert_eq!(types(&log, Dir::In), vec![20, 30], "cut {cut}");
            let seqs: Vec<u32> = log
                .events()
                .iter()
                .filter_map(|e| match e {
                    WireEvent::Plain { seq, .. } => Some(*seq),
                    _ => None,
                })
                .collect();
            assert_eq!(seqs, vec![0, 1], "cut {cut}");
        }
    }

    #[test]
    fn everything_after_newkeys_is_sealed_and_kept_whole() {
        let mut wire = b"SSH-2.0-x\r\n".to_vec();
        wire.extend(test_packet(&[20]));
        wire.extend(test_packet(&[NEWKEYS]));
        let sealed = [0xAAu8; 37];
        wire.extend(sealed);
        let mut log = WireLog::new(Role::Server);
        log.record_outbound(&wire[..wire.len() - 5]);
        log.record_outbound(&wire[wire.len() - 5..]);
        assert_eq!(types(&log, Dir::Out), vec![20, NEWKEYS]);
        let bytes: Vec<u8> = log
            .events()
            .iter()
            .filter_map(|e| match e {
                WireEvent::Sealed { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(bytes, sealed);
    }

    #[test]
    fn an_inbound_newkeys_before_the_key_exchange_stays_in_the_clear() {
        // KEXINIT, then a NEWKEYS the PUT cannot take (no ECDH_INIT yet): the next packets are
        // still cleartext, up to the NEWKEYS after the ECDH_INIT
        let mut wire = b"SSH-2.0-x\r\n".to_vec();
        wire.extend(test_packet(&[20]));
        wire.extend(test_packet(&[NEWKEYS]));
        wire.extend(test_packet(&[30, 1, 2]));
        wire.extend(test_packet(&[NEWKEYS]));
        let sealed = [0xAAu8; 37];
        wire.extend(sealed);
        let mut log = WireLog::new(Role::Server);
        log.record_inbound(&wire);
        assert_eq!(types(&log, Dir::In), vec![20, NEWKEYS, 30, NEWKEYS]);
        let seqs: Vec<u32> = log
            .events()
            .iter()
            .filter_map(|e| match e {
                WireEvent::Plain { seq, .. } => Some(*seq),
                _ => None,
            })
            .collect();
        assert_eq!(seqs, vec![0, 1, 2, 3]);
        assert!(matches!(
            log.events().last(),
            Some(WireEvent::Sealed { dir: Dir::In, bytes }) if bytes[..] == sealed[..]
        ));
        // an ECDH_INIT before the KEXINIT is out of order: it lets no NEWKEYS switch keys
        let mut wire = b"SSH-2.0-x\r\n".to_vec();
        for p in [
            &[30u8, 1][..],
            &[20],
            &[NEWKEYS],
            &[2],
            &[30, 1, 2],
            &[NEWKEYS],
        ] {
            wire.extend(test_packet(p));
        }
        wire.extend(sealed);
        let mut log = WireLog::new(Role::Server);
        log.record_inbound(&wire);
        assert_eq!(types(&log, Dir::In), vec![30, 20, NEWKEYS, 2, 30, NEWKEYS]);
        assert!(matches!(
            log.events().last(),
            Some(WireEvent::Sealed { dir: Dir::In, bytes }) if bytes[..] == sealed[..]
        ));
    }

    /// A KEXINIT payload with these KEX and host-key algorithms.
    fn kexinit(kex: &str, host_key: &str, guess: bool) -> Vec<u8> {
        let mut p = vec![20u8];
        p.extend([7u8; 16]);
        for l in [
            kex,
            host_key,
            "aes256-gcm@openssh.com",
            "aes256-gcm@openssh.com",
            "",
            "",
            "none",
            "none",
            "",
            "",
        ] {
            p.extend((l.len() as u32).to_be_bytes());
            p.extend(l.as_bytes());
        }
        p.push(u8::from(guess));
        p.extend([0, 0, 0, 0]);
        p
    }

    #[test]
    fn the_guessed_packet_of_a_wrong_guess_lets_no_newkeys_switch_keys() {
        // the server prefers another method: the client's guess is wrong, and the server ignores
        // the packet after its KEXINIT (RFC 4253 §7.1), here an ECDH_INIT; its NEWKEYS after that
        // switches no keys, the one after the ECDH_INIT that counts does
        let sealed = [0xAAu8; 37];
        let server = |kex: &str| {
            let mut log = WireLog::new(Role::Server);
            let mut out = b"SSH-2.0-x\r\n".to_vec();
            out.extend(test_packet(&kexinit(kex, "rsa-sha2-256", false)));
            log.record_outbound(&out);
            log
        };
        let mut log = server("mlkem768x25519-sha256,curve25519-sha256");
        let mut wire = b"SSH-2.0-x\r\n".to_vec();
        wire.extend(test_packet(&kexinit(
            "curve25519-sha256",
            "rsa-sha2-256",
            true,
        )));
        for p in [&[30u8, 1][..], &[NEWKEYS], &[30, 1, 2], &[NEWKEYS]] {
            wire.extend(test_packet(p));
        }
        wire.extend(sealed);
        log.record_inbound(&wire);
        assert_eq!(types(&log, Dir::In), vec![20, 30, NEWKEYS, 30, NEWKEYS]);
        assert!(matches!(
            log.events().last(),
            Some(WireEvent::Sealed { dir: Dir::In, bytes }) if bytes[..] == sealed[..]
        ));
        // a right guess: its packet is the method's first message, and the NEWKEYS after it counts
        let mut log = server("curve25519-sha256");
        let mut wire = b"SSH-2.0-x\r\n".to_vec();
        wire.extend(test_packet(&kexinit(
            "curve25519-sha256",
            "rsa-sha2-256",
            true,
        )));
        wire.extend(test_packet(&[30, 1]));
        wire.extend(test_packet(&[NEWKEYS]));
        wire.extend(sealed);
        log.record_inbound(&wire);
        assert_eq!(types(&log, Dir::In), vec![20, 30, NEWKEYS]);
    }

    #[test]
    fn the_two_directions_are_framed_apart() {
        let mut log = WireLog::new(Role::Client);
        let mut out = b"SSH-2.0-x\r\n".to_vec();
        out.extend(test_packet(&[NEWKEYS]));
        out.extend(test_packet(&[5, 0, 0, 0, 0]));
        log.record_outbound(&out);
        assert!(matches!(
            log.events().last(),
            Some(WireEvent::Sealed { dir: Dir::Out, .. })
        ));
        let mut inb = b"SSH-2.0-y\r\n".to_vec();
        inb.extend(test_packet(&[20]));
        log.record_inbound(&inb);
        assert_eq!(types(&log, Dir::In), vec![20]);
    }

    #[test]
    fn a_malformed_stream_is_kept_raw() {
        let mut log = WireLog::new(Role::Client);
        let mut wire = b"SSH-2.0-x\r\n".to_vec();
        wire.extend([0xFF; 64]); // a packet_length beyond any packet
        log.record_inbound(&wire);
        log.record_inbound(&[1, 2, 3]);
        let unframed = log
            .events()
            .iter()
            .filter(|e| matches!(e, WireEvent::Unframed { dir: Dir::In, .. }))
            .count();
        assert_eq!(unframed, 2);
        // a line that never ends
        let mut log = WireLog::new(Role::Client);
        log.record_inbound(&[b'x'; MAX_LINE + 1]);
        assert!(matches!(log.events()[0], WireEvent::Unframed { .. }));
    }

    #[test]
    fn key_records_parse_or_are_counted() {
        let field = |b: &[u8]| [&(b.len() as u32).to_be_bytes()[..], b].concat();
        let rec = [field(&[0, 0, 0, 1, 7]), field(&[1; 32]), field(&[2; 32])].concat();
        let mut log = WireLog::new(Role::Server);
        log.record_keys(&rec);
        log.record_keys(&rec[..10]);
        assert_eq!(log.keys().len(), 1);
        assert_eq!(log.keys()[0].k, vec![0, 0, 0, 1, 7]);
        assert_eq!(log.bad_keys(), 1);
        assert_eq!(log.events(), &[WireEvent::Keys(0)]);
    }

    #[test]
    fn closure_is_recorded_once() {
        let mut log = WireLog::new(Role::Client);
        log.record_closed();
        log.record_closed();
        assert_eq!(log.events(), &[WireEvent::Closed]);
    }
}
