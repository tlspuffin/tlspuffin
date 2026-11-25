//! The wire tap: what each PUT agent was delivered and what it emitted, in its own order.
//!
//! Phase 1 of `hunt/ENTITY-AUTH-GENERALISATION-PLAN.md` (§4.1). `CAgent` records every byte the trace
//! delivers to its PUT (`add_to_inbound`) and every frame the PUT emits (`take_message_from_outbound`)
//! into one `WireLog` per agent session. The log frames both directions the same way, with the
//! existing [`SshMessageDeframer`], so it is the PUT's own view of the wire: one log per agent,
//! independent of the library, read by the wire oracle (`crate::wire_oracle`) and the tests.
//!
//! Each direction is cleartext up to and including its first SSH_MSG_NEWKEYS (RFC 4253 §7.3).
//! Cleartext packets are decoded and numbered with their sequence number (RFC 4253 §6.4). What comes
//! after is kept raw as [`WireEvent::Sealed`] until Phase 2 gives the tap the keys.
//!
//! The log reaches the policy and the tests as a claim of its own type (`SshClaim::wire`,
//! `id() = TypeShape::of::<WireTap>()`), which the differential leaves out
//! (`differential_fuzzing_claims_blacklist`).

use std::cell::{Ref, RefCell};
use std::fmt;
use std::rc::Rc;

use puffin::error::Error;
use puffin::protocol::{Extractable, ProtocolTypes};
use puffin::trace::{Knowledge, Source};
use puffin::{codec, dummy_codec, dummy_extract_knowledge};

use crate::protocol::SshProtocolTypes;
use crate::ssh::deframe::SshMessageDeframer;
use crate::ssh::message::RawSshMessage;

/// SSH_MSG_NEWKEYS (RFC 4253 §12).
const NEWKEYS: u8 = 21;

/// Which way the bytes went, seen from the PUT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    /// Delivered to the PUT by the trace.
    In,
    /// Emitted by the PUT.
    Out,
}

/// One event of an agent's wire log, in the order the agent saw it.
#[derive(Debug, Clone, PartialEq)]
pub enum WireEvent {
    /// An identification string (RFC 4253 §4.2), or a line before it.
    Banner { dir: Dir, line: Vec<u8> },
    /// A cleartext binary packet (before its direction's first NEWKEYS, which is the last one):
    /// its sequence number and its payload (the message number first).
    Plain { dir: Dir, seq: u32, payload: Vec<u8> },
    /// Bytes after their direction's first NEWKEYS: sealed under keys Phase 1 does not have.
    Sealed { dir: Dir, bytes: Vec<u8> },
    /// Bytes the tap could not frame as a packet before NEWKEYS (a mutated or over-long stream).
    Unframed { dir: Dir, bytes: Vec<u8> },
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
            WireEvent::Closed => None,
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

/// The framing state of one direction.
#[derive(Default)]
struct DirState {
    /// Past the direction's first NEWKEYS.
    sealed: bool,
    /// The sequence number of the next packet (RFC 4253 §6.4).
    seq: u32,
}

impl DirState {
    fn classify(&mut self, dir: Dir, frame: &RawSshMessage) -> WireEvent {
        match frame {
            RawSshMessage::Banner(line) => WireEvent::Banner {
                dir,
                line: line.as_bytes().to_vec(),
            },
            RawSshMessage::Packet(packet) if !self.sealed => {
                let payload = packet.payload().to_vec();
                let seq = self.seq;
                self.seq = self.seq.wrapping_add(1);
                if payload.first() == Some(&NEWKEYS) {
                    self.sealed = true;
                }
                WireEvent::Plain { dir, seq, payload }
            }
            other => {
                let mut bytes = Vec::new();
                codec::Codec::encode(other, &mut bytes);
                if self.sealed {
                    WireEvent::Sealed { dir, bytes }
                } else {
                    WireEvent::Unframed { dir, bytes }
                }
            }
        }
    }
}

/// The wire log of one agent session.
pub struct WireLog {
    events: Vec<WireEvent>,
    /// Frames the delivered bytes. The PUT's output is framed by `CAgent`'s own deframer, whose
    /// frames are recorded as they are taken.
    inbound: SshMessageDeframer,
    /// The inbound deframer's buffer overflowed: everything delivered afterwards is unframed.
    inbound_overflowed: bool,
    dir_in: DirState,
    dir_out: DirState,
}

impl Default for WireLog {
    fn default() -> Self {
        Self::new()
    }
}

impl WireLog {
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
            inbound: SshMessageDeframer::new(),
            inbound_overflowed: false,
            dir_in: DirState::default(),
            dir_out: DirState::default(),
        }
    }

    pub fn events(&self) -> &[WireEvent] {
        &self.events
    }

    /// Bytes the trace delivered to the PUT.
    pub fn record_inbound(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.inbound_overflowed {
                self.events.push(WireEvent::Unframed {
                    dir: Dir::In,
                    bytes: bytes.to_vec(),
                });
                return;
            }
            // `&[u8]` reads what fits in the deframer's buffer and advances past it.
            let read = self.inbound.read(&mut bytes).unwrap_or(0);
            self.drain_inbound_frames();
            if read == 0 {
                // A full buffer that frames nothing: a malformed or over-long prefix.
                self.inbound_overflowed = true;
            }
        }
    }

    fn drain_inbound_frames(&mut self) {
        while let Some(frame) = self.inbound.frames.pop_front() {
            let event = self.dir_in.classify(Dir::In, &frame);
            self.events.push(event);
        }
    }

    /// Frames the PUT emitted, as `take_message_from_outbound` returns them.
    pub fn record_outbound<'a>(&mut self, frames: impl IntoIterator<Item = &'a RawSshMessage>) {
        for frame in frames {
            let event = self.dir_out.classify(Dir::Out, frame);
            self.events.push(event);
        }
    }

    /// The PUT refused input (once per closure).
    pub fn record_closed(&mut self) {
        if self.events.last() != Some(&WireEvent::Closed) {
            self.events.push(WireEvent::Closed);
        }
    }
}

/// A shared handle on an agent session's wire log: `CAgent` writes it, the claim list carries it.
#[derive(Clone, Default)]
pub struct WireTap(Rc<RefCell<WireLog>>);

impl WireTap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn log(&self) -> Ref<'_, WireLog> {
        self.0.borrow()
    }

    pub(crate) fn record(&self, f: impl FnOnce(&mut WireLog)) {
        f(&mut self.0.borrow_mut());
    }
}

impl fmt::Debug for WireTap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WireTap({} events)", self.0.borrow().events.len())
    }
}

impl PartialEq for WireTap {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0) || self.0.borrow().events == other.0.borrow().events
    }
}

/// Never compared: the differential leaves wire claims out, and two stacks' wires differ by
/// construction (their own ephemeral keys).
impl comparable::Comparable for WireTap {
    type Desc = ();
    type Change = ();

    fn describe(&self) -> Self::Desc {}

    fn comparison(&self, _other: &Self) -> comparable::Changed<Self::Change> {
        comparable::Changed::Unchanged
    }
}

dummy_extract_knowledge!(SshProtocolTypes, WireTap);
dummy_codec!(SshProtocolTypes, WireTap);

#[cfg(test)]
mod tests {
    use puffin::codec::Codec;

    use super::*;

    /// A cleartext binary packet (RFC 4253 §6) with the given payload and 4 bytes of padding.
    fn packet(payload: &[u8]) -> Vec<u8> {
        let padding = 4usize;
        let packet_length = 1 + payload.len() + padding;
        let mut out = (packet_length as u32).to_be_bytes().to_vec();
        out.push(padding as u8);
        out.extend_from_slice(payload);
        out.extend(std::iter::repeat(0).take(padding));
        out
    }

    fn types(log: &WireLog, dir: Dir) -> Vec<u8> {
        log.events()
            .iter()
            .filter(|e| e.dir() == Some(dir))
            .filter_map(WireEvent::msg_type)
            .collect()
    }

    #[test]
    fn frames_a_banner_and_packets_split_anywhere() {
        let mut wire = b"SSH-2.0-test\r\n".to_vec();
        wire.extend(packet(&[20, 1, 2, 3]));
        wire.extend(packet(&[30, 9]));
        for cut in 0..wire.len() {
            let mut log = WireLog::new();
            log.record_inbound(&wire[..cut]);
            log.record_inbound(&wire[cut..]);
            assert!(
                matches!(&log.events()[0], WireEvent::Banner { dir: Dir::In, .. }),
                "cut {cut}"
            );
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
    fn everything_after_newkeys_is_sealed() {
        let mut wire = packet(&[20]);
        wire.extend(packet(&[NEWKEYS]));
        // A sealed AES-GCM packet: a clear length of 16, 16 bytes of ciphertext, a 16-byte tag.
        let mut sealed = 16u32.to_be_bytes().to_vec();
        sealed.extend([0xAA; 32]);
        wire.extend(&sealed);
        let mut log = WireLog::new();
        log.record_inbound(&wire);
        assert_eq!(types(&log, Dir::In), vec![20, NEWKEYS]);
        assert_eq!(
            log.events().last(),
            Some(&WireEvent::Sealed {
                dir: Dir::In,
                bytes: sealed
            })
        );
    }

    #[test]
    fn the_two_directions_are_framed_apart() {
        let mut log = WireLog::new();
        let newkeys = RawSshMessage::read_bytes(&packet(&[NEWKEYS])).unwrap();
        let after = RawSshMessage::read_bytes(&packet(&[5, 0, 0, 0, 0])).unwrap();
        log.record_outbound([&newkeys, &after]);
        // the outbound direction is sealed after its NEWKEYS; the inbound one is not
        assert!(matches!(
            log.events()[1],
            WireEvent::Sealed { dir: Dir::Out, .. }
        ));
        log.record_inbound(&packet(&[20]));
        assert_eq!(types(&log, Dir::In), vec![20]);
    }

    #[test]
    fn an_unframable_stream_is_kept_raw() {
        let mut log = WireLog::new();
        // a packet_length beyond any packet: not a packet, not a banner
        log.record_inbound(&[0xFF; 64]);
        assert!(log
            .events()
            .iter()
            .all(|e| matches!(e, WireEvent::Unframed { dir: Dir::In, .. })));
        assert!(!log.events().is_empty());
    }

    #[test]
    fn closure_is_recorded_once() {
        let mut log = WireLog::new();
        log.record_closed();
        log.record_closed();
        assert_eq!(log.events(), &[WireEvent::Closed]);
    }
}
