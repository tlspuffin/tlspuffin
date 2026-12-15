// FIXME stabilize sshpuffin and reactivate the dead_code lint
#![allow(dead_code)]

use std::collections::HashSet;
use std::ffi::{c_char, c_void};
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use puffin::agent::{AgentDescriptor, AgentName};
use puffin::claims::GlobalClaimList;
use puffin::error::Error;
use puffin::harness::{to_string, CError};
use puffin::protocol::{OpaqueProtocolMessageFlight, ProtocolBehavior, ProtocolMessageDeframer};
use puffin::put::{Put, PutOptions};
use puffin::put_registry::Factory;
use puffin::stream::Stream;

use crate::claim::{KexSecret, SshClaim, SshClaimInner};
use crate::protocol::{
    AgentType, LoginMethod, RawSshMessageFlight, SshDescriptorConfig, SshProtocolBehavior,
};
use crate::put_registry::bindings::{
    Claim, AGENT, CLAIMER_CB, SSH_AGENT_DESCRIPTOR, SSH_AGENT_ROLE, SSH_LOGIN_METHOD,
    SSH_PUT_INTERFACE,
};
use crate::ssh::deframe::SshMessageDeframer;
use crate::wiretap::{message_name, Dir, Role, WireTap};

// ── Claim FFI bridge ──────────────────────────────────────────────────────
//
// The C harness (both libssh and wolfSSH, symmetrically) builds a completion
// claim carrying the server's entity-authentication belief. The notify
// trampoline decodes the auth-belief fields into `SshClaimInner` so the two
// PUTs' claims can be compared (see the SshClaimInner docs), and the session id,
// which the decryption recipes read. The negotiated algorithms and the phase of
// the C claim are not decoded.

/// Opaque data handed back to us on every `notify`/`destroy` call.
struct ClaimerContext {
    claims: GlobalClaimList<SshClaim>,
    agent_name: AgentName,
    #[allow(dead_code)]
    is_server: bool,
}

/// Read a NUL-terminated C `char` buffer into an owned `String` (lossy on
/// non-UTF-8, which auth user/method names never are).
fn c_str_field_to_string(buf: &[c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// `notify` trampoline: invoked by the C harness at a claim point. Decodes the
/// auth-belief fields of the C `Claim` into a comparable `SshClaimInner`.
extern "C" fn ssh_claim_notify(context: *mut c_void, claim: *mut Claim) {
    if context.is_null() || claim.is_null() {
        return;
    }
    let ctx = unsafe { &*(context as *const ClaimerContext) };
    let c = unsafe { &*claim };
    // Keep only claims that CARRY A SESSION ID (H). Both harnesses emit such claims
    // symmetrically: a post-KEX claim (phase 2, session id set, empty auth belief —
    // fires as soon as KEX completes, so H is available even for traces whose auth
    // is later rejected/aborted), on auth success the completion claim (phase 3,
    // session id + auth belief), and one per rekey, as soon as the agent's outbound
    // keys switch to it, which repeats the auth belief of the claim before it. Claims
    // WITHOUT a session id are dropped: libssh's phase-1/KEX coverage claim (emitted
    // before KEX finishes, so its session id is empty) — which wolfSSH does not emit
    // — would otherwise desync the two PUTs' claim sequences. The result is a
    // symmetric sequence ([post-KEX] on failure, [post-KEX, completion] on success)
    // that the differential compares position-wise; it first merges adjacent equal
    // claims, so a rekey claim never shows in the comparison. `find_claim` always
    // resolves to a session-id-bearing claim for the decryption recipe: the last one,
    // which carries the key-exchange secrets of every epoch. session_id and
    // kex_secrets are #[comparable_ignore] (they differ per stack), so only the auth
    // belief is compared.
    // ...except a claim raising a safety flag, which may come before any KEX completes.
    if c.session_id_len == 0
        && c.auth_while_keying == 0
        && c.host_auth_skipped == 0
        && c.user_auth_unapproved == 0
    {
        return;
    }
    let fp_len = (c.auth_key_fp_len as usize).min(c.auth_key_fp.len());
    let sid_len = (c.session_id_len as usize).min(c.session_id.len());
    let kex_count = (c.kex_count as usize).min(c.kex_secrets.len());
    let inner = SshClaimInner {
        auth_method: c_str_field_to_string(&c.auth_method),
        auth_user: c_str_field_to_string(&c.auth_user),
        auth_key_fp: c.auth_key_fp[..fp_len].to_vec(),
        session_id: c.session_id[..sid_len].to_vec(),
        auth_while_keying: c.auth_while_keying != 0,
        host_auth_skipped: c.host_auth_skipped != 0,
        user_auth_unapproved: c.user_auth_unapproved != 0,
        kex_secrets: c.kex_secrets[..kex_count]
            .iter()
            .map(|s| KexSecret {
                exchange_hash: s.h[..(s.h_len as usize).min(s.h.len())].to_vec(),
                shared_secret: s.k[..(s.k_len as usize).min(s.k.len())].to_vec(),
            })
            .collect(),
    };
    ctx.claims
        .deref_borrow_mut()
        .claim_sized(SshClaim::new(ctx.agent_name, inner));
}

/// `destroy` trampoline: reclaims the boxed `ClaimerContext`.
extern "C" fn ssh_claim_destroy(context: *mut c_void) {
    if !context.is_null() {
        drop(unsafe { Box::from_raw(context as *mut ClaimerContext) });
    }
}

// ── CPut: wraps a compiled C PUT registration ──────────────────────────

#[derive(Clone, Debug)]
pub struct CPut {
    name: String,
    harness_version: String,
    library_version: String,
    capabilities: HashSet<String>,
    interface: SSH_PUT_INTERFACE,
}

impl CPut {
    pub fn new(
        name: impl Into<String>,
        harness_version: impl Into<String>,
        library_version: impl Into<String>,
        capabilities: HashSet<String>,
        interface: SSH_PUT_INTERFACE,
    ) -> Self {
        Self {
            name: name.into(),
            harness_version: harness_version.into(),
            library_version: library_version.into(),
            capabilities,
            interface,
        }
    }
}

impl Factory<SshProtocolBehavior> for CPut {
    fn create(
        &self,
        agent_descriptor: &AgentDescriptor<SshDescriptorConfig>,
        claims: &GlobalClaimList<<SshProtocolBehavior as ProtocolBehavior>::Claim>,
        _options: &PutOptions,
    ) -> Result<Box<dyn Put<SshProtocolBehavior>>, Error> {
        Ok(Box::new(CAgent::new(self, agent_descriptor, claims)?))
    }

    fn name(&self) -> String {
        self.name.clone()
    }

    fn versions(&self) -> Vec<(String, String)> {
        vec![
            ("harness".to_string(), self.harness_version.clone()),
            ("library".to_string(), self.library_version.clone()),
        ]
    }

    fn supports(&self, capability: &str) -> bool {
        self.capabilities.contains(capability)
    }

    fn catalogue(&self) -> Option<puffin::catalogue::PutCatalogue> {
        // Which catalogue entries are active / fixed / unaffected in THIS build: embedded by the
        // harness bundle at build time and read by the catalogue test through this factory.
        // Without it the factory's default `None` makes the catalogue test pass vacuously.
        crate::put_registry::catalogue_states()
            .into_iter()
            .find(|(name, _, _)| *name == self.name)
            .map(|(_, state, instrumentation)| {
                puffin::catalogue::PutCatalogue::from_bundle(state, instrumentation)
            })
    }

    fn clone_factory(&self) -> Box<dyn Factory<SshProtocolBehavior>> {
        Box::new(self.clone())
    }

    fn rng_reseed(&self) {
        // Reset the PUT's deterministic PRNG to its default seed (NULL buffer).
        // Required before each trace execution so runs are reproducible.
        match self.interface.rng_reseed {
            Some(reseed) => unsafe { reseed(std::ptr::null(), 0) },
            None => log::warn!("[RNG] reseed not available for {}", self.name),
        }
    }
}

// ── macros mirrored from tlspuffin/src/put.rs ─────────────────────────────

macro_rules! ccall {
    ($put:expr, $fn:ident) => {
        ($put.interface.agent_interface.$fn.unwrap())()
    };
    ($put:expr, $fn:ident, $($arg:expr),*) => {
        ($put.interface.agent_interface.$fn.unwrap())($($arg),*)
    };
}

macro_rules! take_res {
    ($call:expr) => {
        *unsafe { Box::from_raw($call as *mut Result<String, CError>) }
    };
}

macro_rules! r_ccall {
    ($put:expr, $fn:ident) => {
        take_res!(ccall!($put, $fn))
    };
    ($put:expr, $fn:ident, $($arg:expr),*) => {
        take_res!(ccall!($put, $fn, $($arg),*))
    };
}

// ── CAgent: one live SSH agent backed by the C harness ────────────────────

pub struct CAgent {
    put: CPut,
    descriptor: AgentDescriptor<SshDescriptorConfig>,
    deframer: SshMessageDeframer,
    c_agent: AGENT,
    /// Heap-stable claim callback registered with the C agent. The C side holds
    /// `&*claimer`, so this box must not move for the agent's lifetime, and its
    /// owned `context` is reclaimed in `Drop` via the CB's `destroy` hook.
    claimer: Option<Box<CLAIMER_CB>>,
    /// Uniformised algorithm-list CStrings passed into the C harness. wolfSSH's
    /// `wolfSSH_CTX_SetAlgoList*` stores the raw pointer (it does NOT copy) and
    /// dereferences it later in `SendKexInit`, so these must stay alive for the
    /// whole agent lifetime — not just across `create()`. Kept here for that.
    _algos: Vec<std::ffi::CString>,
    /// The wire log of the current session (`crate::wiretap`), claimed once per session.
    tap: WireTap,
    /// The trace's claim list, where each session's wire claim goes.
    claims: GlobalClaimList<SshClaim>,
    /// Output drained from the harness at `progress` and not yet taken by the trace: served first
    /// by `take_message_from_outbound`, so the trace gets the same bytes in the same order.
    pending_out: Vec<u8>,
    /// A failure the drain met reading the harness, replayed to the trace once `pending_out` is
    /// consumed (a socket error is reported once, and the trace must see it).
    pending_err: Option<std::io::Error>,
    /// The drain's read buffer, kept between ticks.
    scratch: Vec<u8>,
    /// Bytes of the current session delivered one at a time (exact order, [`MAX_EXACT_BYTES`]).
    exact_bytes: usize,
}

/// Whether `CAgent` records anything into the wire log (the default). Off only to measure the cost
/// of the tap itself: the wire oracle then sees empty logs.
static WIRE_TAP: AtomicBool = AtomicBool::new(true);

/// For the evaluation: switch the wire tap (see `WIRE_TAP`).
pub fn set_wire_tap(on: bool) {
    WIRE_TAP.store(on, Ordering::SeqCst);
}

fn tap_on() -> bool {
    WIRE_TAP.load(Ordering::SeqCst)
}

/// Whether `CAgent` drains the PUT's output into the wire log at every `progress` (the default), so
/// that the log orders each output after the input that caused it and before the next one, whenever
/// the trace reads it. Off only to check that draining changes nothing the trace sees.
static OUTPUT_DRAIN: AtomicBool = AtomicBool::new(true);

/// For tests: switch the output drain (see `OUTPUT_DRAIN`).
pub fn set_output_drain(on: bool) {
    OUTPUT_DRAIN.store(on, Ordering::SeqCst);
}

/// Whether new sessions are delivered in exact order, to settle the wire oracle's "Ambiguous order"
/// (`crate::wire_oracle::AMBIGUOUS`). 0: not read yet, 1: on, 2: off.
///
/// By default an input is delivered at once, the PUT settled before it (`CAgent::settle`): the
/// tick's output follows the input's first message, but the PUT may read several messages of one
/// input in one tick, and the tap does not see where among them it emitted its output. In exact
/// order, `add_to_inbound` delivers one byte at a time and lets the PUT settle (progress until it
/// emits nothing) before each byte. The PUT was then waiting for each byte it is given, so what it
/// emits after the byte completing a message, it emitted after reading that message: the wire log's
/// order is the PUT's. It costs a library step per byte, and the PUT never reads two messages at
/// once: a mode to replay a trace in, not to fuzz in.
static EXACT_ORDER: AtomicU8 = AtomicU8::new(0);

/// The most ticks of one settle (`CAgent::settle`, before a delivery, or a byte in exact order)
/// that emit output and read no input: a PUT still emitting after them is not settled. A tick that
/// reads input does not count: what is unread only shrinks, so those ticks are bounded by it. The
/// libssh client reads 4 KiB per tick while it waits for a channel reply, so a 64 KiB delivery
/// takes 16 ticks, and a cap on all ticks made such a session lose its mark, and every tick its
/// order.
pub const MAX_SETTLE: usize = 16;

/// The most ticks of one settle in all, a guard: a PUT still busy after them is not settled.
pub const MAX_SETTLE_TICKS: usize = 4096;

/// The decision of `CAgent::settle` after each tick, apart from the PUT.
#[derive(Debug)]
pub struct Settling {
    /// The bytes delivered and not read yet, after the last tick, if the harness tells.
    unread: Option<usize>,
    /// Ticks that emitted output and read nothing.
    emitting: usize,
    ticks: usize,
}

impl Settling {
    /// Before the first tick, `unread` bytes not read yet.
    pub fn new(unread: Option<usize>) -> Self {
        Settling {
            unread,
            emitting: 0,
            ticks: 0,
        }
    }

    /// After a tick that `emitted` output or not and left `unread` bytes: `Some(true)` the PUT is
    /// settled (the tick emitted nothing and read nothing), `Some(false)` it is not and settling
    /// gives up, `None` tick again.
    pub fn after_tick(&mut self, emitted: bool, unread: Option<usize>) -> Option<bool> {
        let reading = matches!((self.unread, unread), (Some(u), Some(n)) if n < u);
        self.unread = unread;
        self.ticks += 1;
        if !emitted && !reading {
            return Some(true);
        }
        if !reading {
            self.emitting += 1;
        }
        if self.emitting >= MAX_SETTLE || self.ticks >= MAX_SETTLE_TICKS {
            return Some(false);
        }
        None
    }
}

/// The most bytes of one session delivered one at a time in exact order: past it, the rest goes as
/// usual (settled before each delivery) and the log loses the exact mark, so the wire oracle
/// searches its ticks again. A fuzzed trace can carry megabytes, and each byte costs a library step
/// and two log events.
pub const MAX_EXACT_BYTES: usize = 256 * 1024;

/// Whether new sessions are delivered in exact order (see `EXACT_ORDER`): off unless
/// `SSHPUFFIN_EXACT_ORDER=1`, or switched by `set_exact_order`.
pub fn exact_order_on() -> bool {
    match EXACT_ORDER.load(Ordering::SeqCst) {
        1 => true,
        2 => false,
        _ => {
            let on = std::env::var(crate::wire_oracle::EXACT_ORDER_ENV).is_ok_and(|v| v == "1");
            EXACT_ORDER.store(if on { 1 } else { 2 }, Ordering::SeqCst);
            on
        }
    }
}

/// For tests and triage: deliver new sessions in exact order or not (see `EXACT_ORDER`).
pub fn set_exact_order(on: bool) {
    EXACT_ORDER.store(if on { 1 } else { 2 }, Ordering::SeqCst);
}

/// A host identity: hostHonest, the server PUTs' key,
/// or one of the attacker's. Each client agent trusts one, its descriptor's `trusted_host`: by
/// default hostAttackerTrusted, the key a client facing the fuzzer trusts; hostHonest in the seeds
/// where it talks to an honest server PUT. No client trusts hostAttackerUntrusted.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
pub enum HostId {
    Honest,
    #[default]
    AttackerTrusted,
    AttackerUntrusted,
}

/// The public-key blob of host identity `id`.
pub fn host_key_blob(id: HostId) -> Vec<u8> {
    use crate::ssh::fn_impl::fn_crypto::{
        fn_host_attacker_trusted_pubkey_bytes, fn_host_attacker_untrusted_pubkey_bytes,
        fn_host_honest_pubkey_bytes,
    };
    let k_s = match id {
        HostId::Honest => fn_host_honest_pubkey_bytes(),
        HostId::AttackerTrusted => fn_host_attacker_trusted_pubkey_bytes(),
        HostId::AttackerUntrusted => fn_host_attacker_untrusted_pubkey_bytes(),
    }
    .expect("embedded host key");
    k_s.0[4..].to_vec() // without K_S's outer length
}

/// A known_hosts file pinning `id` for the host name the libssh client harness uses
/// ("puffin-dummy"), written once per process and pin.
fn known_hosts_file(id: HostId) -> &'static std::ffi::CStr {
    use std::sync::OnceLock;
    static FILES: [OnceLock<std::ffi::CString>; 3] =
        [OnceLock::new(), OnceLock::new(), OnceLock::new()];
    let i = id as usize;
    FILES[i].get_or_init(|| {
        let path = existing_or_tmp(std::env::temp_dir())
            .join(format!("puffin-known-hosts-{}-{id:?}", std::process::id()));
        let line = format!("puffin-dummy ssh-rsa {}\n", base64(&host_key_blob(id)));
        std::fs::write(&path, line).expect("known_hosts file");
        std::ffi::CString::new(path.to_string_lossy().into_owned()).unwrap()
    })
}

/// `dir` if it exists, else `/tmp`. A campaign started from nix-shell (`tools/general/campaign.sh`)
/// inherits a TMPDIR that nix-shell removes when it exits, and a pinned client would otherwise
/// panic on its known_hosts file there, each panic an objective.
fn existing_or_tmp(dir: std::path::PathBuf) -> std::path::PathBuf {
    if dir.is_dir() {
        dir
    } else {
        std::path::PathBuf::from("/tmp")
    }
}

/// Standard base64 (RFC 4648 §4), for the known_hosts line.
fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (k, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            out.push(if k <= chunk.len() {
                A[(n >> shift) as usize & 63] as char
            } else {
                '='
            });
        }
    }
    out
}

/// Start a session's wire log and claim it for `agent_name`, a client trusting `pin`.
fn claim_new_tap(
    claims: &GlobalClaimList<SshClaim>,
    agent_name: AgentName,
    role: Role,
    pin: Option<HostId>,
) -> WireTap {
    let tap = WireTap::new(role);
    // settling needs the output drained at every tick
    if tap_on() && OUTPUT_DRAIN.load(Ordering::SeqCst) {
        let exact = exact_order_on();
        tap.record(|log| log.mark_settled(exact));
    }
    // the client's pinned host key, for HA2
    if let (Role::Client, Some(id)) = (role, pin) {
        tap.record(|log| log.set_pin(host_key_blob(id)));
    }
    claims
        .deref_borrow_mut()
        .claim_sized(SshClaim::wire(agent_name, tap.clone()));
    tap
}

impl CAgent {
    fn new(
        put: &CPut,
        descriptor: &AgentDescriptor<SshDescriptorConfig>,
        claims: &GlobalClaimList<SshClaim>,
    ) -> Result<Self, Error> {
        // Uniformised algorithm lists (differential fuzzing). Keep the CStrings
        // alive in locals: the C harness reads the pointers synchronously during
        // create(), so they must outlive the call below. A NULL pointer tells the
        // harness to leave the PUT default (single-PUT / non-differential runs).
        let cfg = &descriptor.protocol_config;
        let as_cstring = |s: &Option<String>| {
            s.as_ref()
                .map(|v| std::ffi::CString::new(v.as_str()).unwrap())
        };
        let kex_c = as_cstring(&cfg.kex);
        let ciphers_c = as_cstring(&cfg.ciphers);
        let macs_c = as_cstring(&cfg.macs);
        let hostkey_c = as_cstring(&cfg.hostkey_algos);
        let server_sig_algs_c = as_cstring(&cfg.server_sig_algs);
        let as_ptr =
            |c: &Option<std::ffi::CString>| c.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
        // host-key pinning, clients only; the blob lives until create() returns
        let pin = match cfg.typ {
            AgentType::Client => Some(cfg.trusted_host),
            AgentType::Server => None,
        };
        let pin_blob = pin.map(host_key_blob).unwrap_or_default();

        let c_descriptor = SSH_AGENT_DESCRIPTOR {
            name: descriptor.name.into(),
            role: match cfg.typ {
                AgentType::Client => SSH_AGENT_ROLE::SSH_CLIENT,
                AgentType::Server => SSH_AGENT_ROLE::SSH_SERVER,
            },
            kex: as_ptr(&kex_c),
            ciphers: as_ptr(&ciphers_c),
            macs: as_ptr(&macs_c),
            hostkey_algos: as_ptr(&hostkey_c),
            server_sig_algs: as_ptr(&server_sig_algs_c),
            known_hosts: pin.map_or(std::ptr::null(), |id| known_hosts_file(id).as_ptr()),
            host_key_pin: if pin_blob.is_empty() {
                std::ptr::null()
            } else {
                pin_blob.as_ptr()
            },
            host_key_pin_len: pin_blob.len(),
            login_method: match cfg.login_method {
                None => SSH_LOGIN_METHOD::SSH_LOGIN_DEFAULT,
                Some(LoginMethod::Password) => SSH_LOGIN_METHOD::SSH_LOGIN_PASSWORD,
                Some(LoginMethod::KeyboardInteractive) => {
                    SSH_LOGIN_METHOD::SSH_LOGIN_KEYBOARD_INTERACTIVE
                }
                Some(LoginMethod::Publickey) => SSH_LOGIN_METHOD::SSH_LOGIN_PUBLICKEY,
            },
            client_key_first: u8::from(cfg.client_key_first),
        };

        let c_agent = unsafe { (put.interface.create.unwrap())(&c_descriptor as *const _) };

        if c_agent.is_null() {
            return Err(Error::Put("C SSH agent creation failed".to_owned()));
        }

        // Register the claim callback. The context owns a clone of the global
        // claim list (Rc-backed) plus this agent's identity. The C harness emits a
        // completion claim (auth-belief + the session id / exchange hash H) which
        // the notify trampoline (`ssh_claim_notify`) decodes into `SshClaimInner`.
        // Two consumers: the differential compares the auth-belief fields across
        // PUTs (catching identity-attribution divergences that USERAUTH_SUCCESS, being
        // identity-less on the wire, hides), and the s2c decryption recipe sources
        // each PUT's H from `session_id` (see `fn_claim_exchange_hash`). Requires the
        // vendors built with the "claimer" instrumentation (-DHAS_CLAIMS); without it
        // the harness emits an empty session_id and the recipe falls back to failing
        // decode, which is caught by the verification gates.
        let context = Box::new(ClaimerContext {
            claims: claims.clone(),
            agent_name: descriptor.name,
            is_server: matches!(descriptor.protocol_config.typ, AgentType::Server),
        });
        let claimer = Box::new(CLAIMER_CB {
            context: Box::into_raw(context) as *mut c_void,
            notify: Some(ssh_claim_notify),
            destroy: Some(ssh_claim_destroy),
        });
        if let Some(register) = put.interface.agent_interface.register_claimer {
            unsafe { register(c_agent, &*claimer as *const _) };
        }

        let tap = claim_new_tap(claims, descriptor.name, role_of(descriptor), pin);

        Ok(Self {
            put: put.clone(),
            descriptor: descriptor.clone(),
            deframer: SshMessageDeframer::new(),
            c_agent,
            claimer: Some(claimer),
            // Move (not copy) the CStrings in: their heap buffers keep the same
            // address, so the pointers the harness stored stay valid until Drop.
            _algos: [kex_c, ciphers_c, macs_c, hostkey_c, server_sig_algs_c]
                .into_iter()
                .flatten()
                .collect(),
            tap,
            claims: claims.clone(),
            pending_out: Vec::new(),
            pending_err: None,
            scratch: vec![0u8; 16 * 1024],
            exact_bytes: 0,
        })
    }
}

/// The host key a client agent of `descriptor` trusts (`None` for a server).
fn pin_of(descriptor: &AgentDescriptor<SshDescriptorConfig>) -> Option<HostId> {
    match descriptor.protocol_config.typ {
        AgentType::Client => Some(descriptor.protocol_config.trusted_host),
        AgentType::Server => None,
    }
}

fn role_of(descriptor: &AgentDescriptor<SshDescriptorConfig>) -> Role {
    match descriptor.protocol_config.typ {
        AgentType::Client => Role::Client,
        AgentType::Server => Role::Server,
    }
}

impl CAgent {
    /// Move the harness's key-log records (one per key derivation since the last call) into the
    /// current session's wire log. A build without the key-log instrument has none.
    fn drain_keylog(&mut self) {
        let Some(take) = self.put.interface.take_keylog else {
            return;
        };
        let mut buf = [0u8; 4096]; // a record is at most 2304 bytes (instrument_keylog.cmake)
        loop {
            let len = unsafe { take(self.c_agent, buf.as_mut_ptr(), buf.len()) };
            if len == 0 || len > buf.len() {
                return;
            }
            if tap_on() {
                self.tap.record(|log| log.record_keys(&buf[..len]));
            }
        }
    }

    /// Read what the PUT has emitted so far into the wire log and `pending_out` (see
    /// [`OUTPUT_DRAIN`]), after a tick marker. Stops at the first read that returns nothing or
    /// would block; a failure is kept for `take_message_from_outbound` to return, after the
    /// bytes read before it.
    fn drain_output(&mut self) {
        if !OUTPUT_DRAIN.load(Ordering::SeqCst) || !tap_on() || self.pending_err.is_some() {
            return;
        }
        self.tap.record(|log| log.record_tick());
        loop {
            let mut reader = CReader {
                put: &self.put,
                c_agent: self.c_agent,
                tap: &self.tap,
            };
            match reader.read(&mut self.scratch) {
                Ok(0) => return,
                Ok(n) => self.pending_out.extend_from_slice(&self.scratch[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return,
                Err(e) => {
                    self.pending_err = Some(e);
                    return;
                }
            }
        }
    }
}

impl Put<SshProtocolBehavior> for CAgent {
    fn progress(&mut self) -> Result<(), Error> {
        let result = r_ccall!(self.put, progress, self.c_agent);
        // The keys this tick derived, then what it emitted, whatever it returned.
        self.drain_keylog();
        self.drain_output();
        result?;
        Ok(())
    }

    fn reset(&mut self, new_name: puffin::agent::AgentName) -> Result<(), Error> {
        // The old session's last key records and output go to its own log.
        self.drain_keylog();
        self.drain_output();
        r_ccall!(self.put, reset, self.c_agent, new_name.into(), 0u8)?;
        // Only once the C side has reset: the new name, and the old session's unread output is
        // dropped with it, as it was before the drain.
        self.descriptor.name = new_name;
        if let Some(claimer) = &self.claimer {
            // The claims of the new session belong to the new name.
            unsafe { (*(claimer.context as *mut ClaimerContext)).agent_name = new_name };
        }
        self.pending_out.clear();
        self.pending_err = None;
        self.exact_bytes = 0;
        // A new session, so a new wire log under the new name.
        self.tap = claim_new_tap(
            &self.claims,
            new_name,
            role_of(&self.descriptor),
            pin_of(&self.descriptor),
        );
        // The C side restarts the session (a fresh handshake, plaintext again), so
        // the deframer must drop any buffered bytes AND its post-NewKeys encrypted
        // state — otherwise the new handshake's plaintext KEXINIT would be treated
        // as ciphertext.
        self.deframer = SshMessageDeframer::new();
        Ok(())
    }

    fn descriptor(&self) -> &AgentDescriptor<SshDescriptorConfig> {
        &self.descriptor
    }

    fn describe_state(&self) -> String {
        unsafe { to_string(ccall!(self.put, describe_state, self.c_agent)) }
    }

    fn is_state_successful(&self) -> bool {
        unsafe { ccall!(self.put, is_state_successful, self.c_agent) }
    }

    /// From the session's wire log, decrypted: whether a USERAUTH_SUCCESS went out or came in, and
    /// the last messages the PUT sent. The harnesses' DONE is narrower than acceptance (a server is
    /// DONE once a channel carries a session request), so a seed that ends accepted but before a
    /// session request reads "not successful" there; this says what happened.
    fn describe_outcome(&self) -> Option<String> {
        use crate::wire_crypto::{decrypt, message_types, Tail};
        let log = self.tap.log();
        let decrypted = decrypt(&log);
        let sent = message_types(&log, &decrypted, Dir::Out);
        let received = message_types(&log, &decrypted, Dir::In);
        const USERAUTH_SUCCESS: u8 = 52;
        let success = if sent.contains(&USERAUTH_SUCCESS) {
            "USERAUTH_SUCCESS sent"
        } else if received.contains(&USERAUTH_SUCCESS) {
            "USERAUTH_SUCCESS received"
        } else {
            "no USERAUTH_SUCCESS"
        };
        let last = if sent.is_empty() {
            "nothing sent".to_string()
        } else {
            let names: Vec<String> = sent[sent.len().saturating_sub(4)..]
                .iter()
                .map(|t| message_name(*t).map_or_else(|| t.to_string(), str::to_owned))
                .collect();
            format!("last sent: {}", names.join(", "))
        };
        // what the tap could not read: a message number list without it would mislead
        let unread = |dir: Dir, what: &str| match decrypted.tail(dir) {
            Tail::NoKeys { why, .. } => format!("; {what} undecryptable from there ({why})"),
            Tail::Failed { why, .. } => format!("; {what} not decrypted from there ({why})"),
            Tail::Complete | Tail::Incomplete(_) => String::new(),
        };
        Some(format!(
            "{success}, {last}{}{}",
            unread(Dir::Out, "what it sent"),
            unread(Dir::In, "what it received")
        ))
    }

    fn shutdown(&mut self) -> String {
        "shutdown not implemented".to_owned()
    }

    fn version() -> String
    where
        Self: Sized,
    {
        "C harness / libssh".to_owned()
    }
}

impl CAgent {
    /// Write `bytes` to the harness and record what it took. Whether it took them all.
    fn deliver(&mut self, bytes: &[u8]) -> bool {
        let mut written = 0usize;
        let result = r_ccall!(
            self.put,
            add_inbound,
            self.c_agent,
            bytes.as_ptr(),
            bytes.len(),
            &mut written as *mut usize
        );
        // only the bytes the PUT got (a short non-blocking write delivers a prefix)
        let delivered = &bytes[..written.min(bytes.len())];
        if let Err(cerror) = result {
            // Benign and expected during fuzzing: when a mutated trace drives the
            // PUT to reject input and close the connection, the next inbound write
            // returns EPIPE ("Broken pipe"). This is the PUT correctly tearing
            // down on malformed input, not a harness error — log at DEBUG so it
            // doesn't flood error.log and mask real failures.
            log::debug!("SSH C PUT add_to_inbound() failed: {}", cerror.reason);
            if tap_on() {
                // what was written before the failure was delivered
                self.tap.record(|log| log.record_inbound(delivered));
                // a full socket is not a closed one
                if !matches!(cerror.kind, puffin::harness::CErrorKind::IOWouldBlock) {
                    self.tap.record(|log| log.record_closed());
                }
            }
            return false;
        }
        if tap_on() {
            self.tap.record(|log| log.record_inbound(delivered));
        }
        delivered.len() == bytes.len()
    }

    /// The bytes delivered to the PUT that it has not read yet, if the harness tells
    /// (`unread_inbound` in `ssh.h`).
    fn unread_inbound(&self) -> Option<usize> {
        let unread = self.put.interface.unread_inbound?;
        Some(unsafe { unread(self.c_agent) })
    }

    /// Progress until a tick emits nothing and reads nothing, so that the PUT is waiting for input
    /// when it is given some (`WireLog::settled`). A tick that emits nothing may still be reading:
    /// libssh reads 4 KiB per poll and the harness bounds its polls per tick, so a large delivery
    /// takes several ticks, and the PUT's answer to it would otherwise follow the next delivery.
    /// False if a tick failed. A PUT that settling gives up on ([`Settling`]) is not settled: its
    /// log loses the mark.
    fn settle(&mut self) -> bool {
        let mut settling = Settling::new(self.unread_inbound());
        loop {
            let before = self.tap.log().output_events();
            if self.progress().is_err() {
                return false;
            }
            let emitted = self.tap.log().output_events() != before;
            match settling.after_tick(emitted, self.unread_inbound()) {
                Some(true) => return true,
                Some(false) => break,
                None => {}
            }
        }
        self.tap.record(|log| log.unsettle());
        true
    }

    /// Exact order (see `EXACT_ORDER`): one byte at a time, the PUT settled before each. A failed
    /// tick or write ends it, the rest going at once as it would have. Past [`MAX_EXACT_BYTES`] in
    /// the session, the rest goes as usual and the log is no longer exact.
    fn deliver_exactly(&mut self, message: &[u8]) {
        if self.exact_bytes + message.len() > MAX_EXACT_BYTES {
            self.tap.record(|log| log.lose_exact_order());
            self.settle();
            self.deliver(message);
            return;
        }
        self.exact_bytes += message.len();
        for i in 0..message.len() {
            if !self.settle() {
                self.deliver(&message[i..]);
                return;
            }
            if !self.deliver(&message[i..=i]) {
                return;
            }
        }
    }
}

impl Stream<SshProtocolBehavior> for CAgent {
    fn add_to_inbound(&mut self, message: &puffin::algebra::ConcreteMessage) {
        let (settled, exact) = {
            let log = self.tap.log();
            (log.settled(), log.exact_order())
        };
        if exact {
            self.deliver_exactly(message);
        } else {
            // A failed tick leaves the PUT as it is; the input goes to it as it would have.
            if settled {
                self.settle();
            }
            self.deliver(message);
        }
    }

    fn take_message_from_outbound(
        &mut self,
        output_flight: &mut Option<RawSshMessageFlight>,
    ) -> Result<(), Error> {
        let mut flight = RawSshMessageFlight::new();

        loop {
            if let Some(msg) = self.deframer.pop_frame() {
                flight.push(msg);
            } else {
                let mut reader = OutReader {
                    pending: &mut self.pending_out,
                    pending_err: &mut self.pending_err,
                    harness: CReader {
                        put: &self.put,
                        c_agent: self.c_agent,
                        tap: &self.tap,
                    },
                };

                match self.deframer.read(&mut reader) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(err) => match err.kind() {
                        std::io::ErrorKind::WouldBlock => break,
                        _ => {
                            *output_flight = (!flight.messages.is_empty()).then_some(flight);
                            return Err(err.into());
                        }
                    },
                }
            }
        }

        *output_flight = (!flight.messages.is_empty()).then_some(flight);
        Ok(())
    }
}

impl Drop for CAgent {
    fn drop(&mut self) {
        // Take this session's last key records: the instrument's ring is keyed by the session
        // pointer, which the allocator may reuse for a later session.
        self.drain_keylog();
        // Destroy the C agent first so it can no longer invoke the callback,
        // then reclaim the callback's context.
        unsafe {
            ccall!(self.put, destroy, self.c_agent);
        }
        if let Some(claimer) = self.claimer.take() {
            if let Some(destroy) = claimer.destroy {
                unsafe { destroy(claimer.context) };
            }
        }
    }
}

// ── CReader: bridges the C take_outbound into Rust's io::Read ────────────

struct CReader<'a> {
    put: &'a CPut,
    c_agent: AGENT,
    /// Every byte read from the harness also goes to the wire log, before any framing.
    tap: &'a WireTap,
}

impl<'a> Read for CReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut readbytes = 0usize;

        let result = r_ccall!(
            self.put,
            take_outbound,
            self.c_agent,
            buf.as_mut_ptr(),
            buf.len(),
            &mut readbytes
        );

        match result {
            Ok(_) => {
                if tap_on() {
                    self.tap
                        .record(|log| log.record_outbound(&buf[..readbytes.min(buf.len())]));
                }
                Ok(readbytes)
            }
            Err(cerror) => Err(cerror.into()),
        }
    }
}

/// The PUT's output for the deframer: first what `drain_output` already took from the harness (and
/// recorded), then the harness itself.
struct OutReader<'a> {
    pending: &'a mut Vec<u8>,
    pending_err: &'a mut Option<std::io::Error>,
    harness: CReader<'a>,
}

impl<'a> Read for OutReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pending.is_empty() {
            if let Some(e) = self.pending_err.take() {
                return Err(e);
            }
            return self.harness.read(buf);
        }
        let n = self.pending.len().min(buf.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Ok(n)
    }
}

#[cfg(test)]
mod known_hosts_tests {
    use super::*;

    /// A TMPDIR that is gone falls back to /tmp, and the known_hosts file is written there.
    #[test]
    fn a_missing_temporary_directory_falls_back_to_tmp() {
        let gone = std::path::PathBuf::from("/nonexistent/nix-shell-gone");
        assert_eq!(existing_or_tmp(gone), std::path::PathBuf::from("/tmp"));
        let here = std::env::temp_dir();
        if here.is_dir() {
            assert_eq!(existing_or_tmp(here.clone()), here);
        }
        let path = known_hosts_file(HostId::AttackerTrusted)
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .starts_with("puffin-dummy ssh-rsa "),
            "{path}"
        );
    }
}

#[cfg(test)]
mod settle_tests {
    use super::{Settling, MAX_SETTLE, MAX_SETTLE_TICKS};

    /// The number of ticks until settling decides, and its decision, for ticks that emit (or not)
    /// and leave the given unread counts.
    fn run(
        start: Option<usize>,
        ticks: impl IntoIterator<Item = (bool, Option<usize>)>,
    ) -> (usize, Option<bool>) {
        let mut s = Settling::new(start);
        for (i, (emitted, unread)) in ticks.into_iter().enumerate() {
            if let Some(d) = s.after_tick(emitted, unread) {
                return (i + 1, Some(d));
            }
        }
        (0, None)
    }

    #[test]
    fn a_quiet_tick_settles() {
        assert_eq!(run(Some(0), [(false, Some(0))]), (1, Some(true)));
        assert_eq!(
            run(None, [(false, None)]),
            (1, Some(true)),
            "a harness that does not tell"
        );
    }

    /// The libssh client in its channel state: 65,572 bytes, 4 KiB per silent tick, are 17 reading
    /// ticks, then a quiet one. The cap on all ticks made such a session lose its mark.
    #[test]
    fn reading_ticks_do_not_count() {
        let unread = |i: usize| Some(65_572usize.saturating_sub(4096 * (i + 1)));
        let ticks = (0..17)
            .map(|i| (false, unread(i)))
            .chain([(true, Some(0)), (false, Some(0))]);
        assert_eq!(run(Some(65_572), ticks), (19, Some(true)));
    }

    #[test]
    fn a_put_that_keeps_emitting_is_not_settled() {
        assert_eq!(
            run(Some(0), std::iter::repeat((true, Some(0)))),
            (MAX_SETTLE, Some(false))
        );
        assert_eq!(
            run(None, std::iter::repeat((true, None))),
            (MAX_SETTLE, Some(false))
        );
        // ticks that read are bounded by the guard alone
        let reading = (0..).map(|i: usize| (true, Some(usize::MAX - 1 - i)));
        assert_eq!(
            run(Some(usize::MAX), reading),
            (MAX_SETTLE_TICKS, Some(false))
        );
    }
}

#[cfg(test)]
mod pin_tests {
    #[test]
    fn base64_is_rfc_4648() {
        for (raw, b64) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(super::base64(raw.as_bytes()), b64);
        }
    }
}
