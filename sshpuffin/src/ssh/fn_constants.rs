#![allow(clippy::ptr_arg)]
#![allow(dead_code)]

use puffin::algebra::error::FnError;

use crate::ssh::message::{
    AlgoName, ServiceName, SshBytes, SshMsgNumber, SshMsgOrdinal, SshPublicKeyBlob, Username,
    VersionString,
};

pub fn fn_true() -> Result<bool, FnError> {
    Ok(true)
}
pub fn fn_false() -> Result<bool, FnError> {
    Ok(false)
}

// NOTE: the `fn_seq_0..16` (u64) sequence-number constants were removed in the
// phase-8 cleanup. SSH packet sequence numbers in the decryption recipes are
// carried by the `fn_u32_*` atoms (AES-GCM nonce counter is u32-derived); no
// signature-registered function consumes a `u64`, so the `fn_seq_*` atoms were
// unslottable in term generation — pure noise in the mutator's atom space.

pub fn fn_empty_bytes_vec() -> Result<Vec<u8>, FnError> {
    Ok(vec![])
}

// ── u32 constants (channel IDs, counters, reason codes, window sizes) ────────
//
// ALL generic `fn_u32_*` atoms live here: small values 0..=15 (channel ids,
// AES-GCM packet counters, reason codes), the boundary values `u32::MAX` /
// 0x10000, and the `fn_u32_auto` counter sentinel. Semantically named u32
// atoms stay next to their feature (`fn_disconnect_reason_*`, `fn_port_ssh`).

pub fn fn_u32_0() -> Result<u32, FnError> {
    Ok(0)
}
pub fn fn_u32_1() -> Result<u32, FnError> {
    Ok(1)
}
pub fn fn_u32_2() -> Result<u32, FnError> {
    Ok(2)
}
pub fn fn_u32_3() -> Result<u32, FnError> {
    Ok(3)
}
pub fn fn_u32_4() -> Result<u32, FnError> {
    Ok(4)
}
pub fn fn_u32_5() -> Result<u32, FnError> {
    Ok(5)
}
pub fn fn_u32_6() -> Result<u32, FnError> {
    Ok(6)
}
pub fn fn_u32_7() -> Result<u32, FnError> {
    Ok(7)
}
pub fn fn_u32_8() -> Result<u32, FnError> {
    Ok(8)
}
pub fn fn_u32_9() -> Result<u32, FnError> {
    Ok(9)
}
pub fn fn_u32_10() -> Result<u32, FnError> {
    Ok(10)
}
pub fn fn_u32_11() -> Result<u32, FnError> {
    Ok(11)
}
pub fn fn_u32_12() -> Result<u32, FnError> {
    Ok(12)
}
pub fn fn_u32_13() -> Result<u32, FnError> {
    Ok(13)
}
pub fn fn_u32_14() -> Result<u32, FnError> {
    Ok(14)
}
pub fn fn_u32_15() -> Result<u32, FnError> {
    Ok(15)
}

/// Sentinel AES-GCM packet counter, resolved per-execution by
/// [`SshProtocolTypes::preprocess_trace`](crate::protocol::SshProtocolTypes) to the
/// packet's true c2s wire position (index since the last NEWKEYS). A seed authors
/// its `fn_encrypt_packet_aesgcm` counter argument with this instead of a fixed
/// `fn_u32_N` so that step-deleting / reordering mutations — which shift every
/// later packet's wire position — keep the GCM nonce sequence valid, letting the
/// mutator autonomously reach the RFC 4253 §7.1 incomplete-rekey state.
///
/// The renumbering pass matches this atom by its FUNCTION SYMBOL (`fn_u32_auto`),
/// never by the value returned here, so the concrete value is only a reserved
/// marker that must never collide with a real counter; it is never actually read
/// as a counter. `u32::MAX - 1` is used (real per-epoch counters are small).
pub const U32_AUTO_SENTINEL: u32 = u32::MAX - 1;
pub fn fn_u32_auto() -> Result<u32, FnError> {
    Ok(U32_AUTO_SENTINEL)
}
pub fn fn_u32_max() -> Result<u32, FnError> {
    Ok(u32::MAX)
}
/// 0x10000 — just past the typical 64 KiB channel-window / packet boundary.
pub fn fn_u32_0x10000() -> Result<u32, FnError> {
    Ok(0x10000)
}

// ── SSH message numbers (RFC 4250 §4.1.2) ────────────────────────────────────
// Select a message out of a decrypted flight (`fn_decrypted_message`), e.g. the
// server's rekey KEX_ECDH_REPLY or the client's CHANNEL_OPEN.

pub fn fn_msg_kexinit() -> Result<SshMsgNumber, FnError> {
    Ok(SshMsgNumber::new(20))
}
pub fn fn_msg_kex_ecdh_init() -> Result<SshMsgNumber, FnError> {
    Ok(SshMsgNumber::new(30))
}
pub fn fn_msg_kex_ecdh_reply() -> Result<SshMsgNumber, FnError> {
    Ok(SshMsgNumber::new(31))
}
pub fn fn_msg_userauth_pk_ok() -> Result<SshMsgNumber, FnError> {
    Ok(SshMsgNumber::new(60))
}
pub fn fn_msg_channel_open() -> Result<SshMsgNumber, FnError> {
    Ok(SshMsgNumber::new(90))
}
pub fn fn_msg_channel_open_confirmation() -> Result<SshMsgNumber, FnError> {
    Ok(SshMsgNumber::new(91))
}
pub fn fn_msg_channel_window_adjust() -> Result<SshMsgNumber, FnError> {
    Ok(SshMsgNumber::new(93))
}
pub fn fn_msg_channel_request() -> Result<SshMsgNumber, FnError> {
    Ok(SshMsgNumber::new(98))
}

/// Which occurrence of a message number to select (`fn_decrypted_message`): the
/// first, or the second (e.g. the KEXINIT of a rekey).
pub fn fn_ordinal_first() -> Result<SshMsgOrdinal, FnError> {
    Ok(SshMsgOrdinal(0))
}
pub fn fn_ordinal_second() -> Result<SshMsgOrdinal, FnError> {
    Ok(SshMsgOrdinal(1))
}

// ── Channel parameters (RFC 4254 §5.1, §5.2) ─────────────────────────────────

/// The window a session channel opens with: 2 MiB, OpenSSH's session default.
pub fn fn_window_size_default() -> Result<u32, FnError> {
    Ok(2 * 1024 * 1024)
}
/// The largest packet a session channel accepts: 32 KiB, OpenSSH's session default
/// (RFC 4253 §6.1 requires every implementation to handle 32768-byte payloads).
pub fn fn_max_packet_size_default() -> Result<u32, FnError> {
    Ok(32 * 1024)
}
/// The CHANNEL_EXTENDED_DATA type code of stderr, SSH_EXTENDED_DATA_STDERR.
pub fn fn_extended_data_stderr() -> Result<u32, FnError> {
    Ok(1)
}

// ── SSH service names (RFC 4253 §10) ─────────────────────────────────────────
// Typed as `ServiceName` (not `SshBytes`) so the mutator only substitutes a
// service name into a service slot — the bad-service class.

pub fn fn_ssh_userauth() -> Result<ServiceName, FnError> {
    Ok(ServiceName::new(b"ssh-userauth".to_vec()))
}
pub fn fn_ssh_connection() -> Result<ServiceName, FnError> {
    Ok(ServiceName::new(b"ssh-connection".to_vec()))
}

/// Placeholder exec command ("ssh-userauth" bytes) for the channel-exec seeds.
/// A plain `SshBytes` command payload — historically the seeds reused the
/// `ssh-userauth` service-name atom here as arbitrary non-empty command bytes;
/// now that service names are typed `ServiceName`, this keeps the exact wire
/// bytes while decoupling the exec-command slot from the service-name type.
pub fn fn_exec_command_userauth() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"ssh-userauth".to_vec()))
}

// ── Auth method names ────────────────────────────────────────────────────────

pub fn fn_method_password() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"password".to_vec()))
}
pub fn fn_method_publickey() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"publickey".to_vec()))
}
/// OpenSSH's host-bound publickey method (`PROTOCOL` §2.5), libssh 0.12's client default.
pub fn fn_method_publickey_hostbound() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(
        b"publickey-hostbound-v00@openssh.com".to_vec(),
    ))
}
pub fn fn_method_none() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"none".to_vec()))
}
/// RFC 4256 (plan item A of `hunt/PLAN-2026-11-28.md`).
pub fn fn_method_keyboard_interactive() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"keyboard-interactive".to_vec()))
}
/// The auth-method name "keyboard-interactive" as a name-list entry: what a USERAUTH_FAILURE lists
/// among the authentications that can continue. An [`AlgoName`], the name-lists' element type, so
/// the mutator also swaps it with the other names a list may carry.
pub fn fn_auth_name_keyboard_interactive() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"keyboard-interactive".to_vec()))
}

// ── Common field values ──────────────────────────────────────────────────────

/// userHonest: the honest client PUTs' account (hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md). Its
/// name is public; its password ([`PASSWORD_HONEST`]) and key are not the attacker's.
pub fn fn_username_honest() -> Result<Username, FnError> {
    Ok(Username::new(b"userHonest".to_vec()))
}

/// userHonest's password: a secret of the honest PUTs' setup, no symbol of the signature, for tests
/// that build honest wire logs only.
pub const PASSWORD_HONEST: &[u8] = b"passwordHonest";

/// "SSH-2.0-puffin" as SshBytes (no \\r\\n) — used as the attacker's banner ID.
pub fn fn_puffin_id() -> Result<VersionString, FnError> {
    Ok(VersionString::new(b"SSH-2.0-puffin".to_vec()))
}
pub fn fn_channel_session() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"session".to_vec()))
}

// ── A non-empty placeholder for ECDH keys / opaque byte blobs ───────────────
//
// 32 bytes of non-zero data so the fuzzer can build a KexEcdhInit that passes
// the "empty key" guard in libssh and reaches the actual key-validation logic.

// ── SSH algorithm name constants ──────────────────────────────────────────────
//
// Having realistic algorithm strings (not just random bytes) lets the attacker
// seeds get past the early algorithm-name validation and exercise deeper code
// paths in key verification and signature checking.

pub fn fn_algo_ssh_ed25519() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"ssh-ed25519".to_vec()))
}
pub fn fn_algo_ecdsa_sha2_nistp256() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"ecdsa-sha2-nistp256".to_vec()))
}
pub fn fn_algo_rsa_sha2_256() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"rsa-sha2-256".to_vec()))
}
pub fn fn_algo_curve25519_sha256() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"curve25519-sha256".to_vec()))
}
pub fn fn_algo_aes256_gcm() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"aes256-gcm@openssh.com".to_vec()))
}

// ── Additional algorithm-name atoms ──────────────────────────────────────────
//
// These give the DY mutator a rich pool of algorithm names to splice into the
// negotiation lists built by `fn_kex_init` (via `fn_namelist_*` + the typed
// list wrappers). They cover ciphers/MACs/KEX/host-key schemes we do NOT
// implement crypto for: offering them lets the fuzzer exercise the PUTs'
// negotiation / downgrade / algorithm-confusion handling even though a handshake
// on the alternative suite would not complete.

pub fn fn_algo_aes128_gcm() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"aes128-gcm@openssh.com".to_vec()))
}
pub fn fn_algo_aes128_ctr() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"aes128-ctr".to_vec()))
}
pub fn fn_algo_aes256_ctr() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"aes256-ctr".to_vec()))
}
pub fn fn_algo_3des_cbc() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"3des-cbc".to_vec()))
}
pub fn fn_algo_chacha20_poly1305() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"chacha20-poly1305@openssh.com".to_vec()))
}
pub fn fn_algo_hmac_sha2_256() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"hmac-sha2-256".to_vec()))
}
pub fn fn_algo_hmac_sha2_512() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"hmac-sha2-512".to_vec()))
}
pub fn fn_algo_hmac_sha1() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"hmac-sha1".to_vec()))
}
pub fn fn_algo_none() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"none".to_vec()))
}
pub fn fn_algo_dh_group14_sha256() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"diffie-hellman-group14-sha256".to_vec()))
}
/// `diffie-hellman-group16-sha512`: a KEX whose exchange hash is SHA-512 (64 bytes, against the
/// 32 of curve25519-sha256 and group14-sha256), the only KEX name of the signature whose digest
/// differs in size from the default one. Rekeying a curve25519 session to it reaches
/// CVE-2021-3634 (libssh < 0.9.6 sizes the carried-over session id with the new digest length).
pub fn fn_algo_dh_group16_sha512() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"diffie-hellman-group16-sha512".to_vec()))
}
pub fn fn_algo_ssh_rsa() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"ssh-rsa".to_vec()))
}
pub fn fn_algo_rsa_sha2_512() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"rsa-sha2-512".to_vec()))
}
/// Terrapin / strict-KEX negotiation marker (sent as a pseudo-algorithm in the
/// KEXINIT lists). Lets the fuzzer add/remove strict-kex from the offer.
pub fn fn_algo_kex_strict_c() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"kex-strict-c-v00@openssh.com".to_vec()))
}
pub fn fn_algo_kex_strict_s() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"kex-strict-s-v00@openssh.com".to_vec()))
}
/// An unrecognized algorithm name, for exercising unknown-algorithm handling.
pub fn fn_algo_unknown() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"x-unknown-algo@puffin".to_vec()))
}
/// RFC 8308 ext-info-c marker: included in the client KEXINIT to advertise
/// EXT_INFO support, so the server will then accept a client SSH_MSG_EXT_INFO.
pub fn fn_algo_ext_info_c() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"ext-info-c".to_vec()))
}

// ── EXT_INFO extension names / values (RFC 8308) ─────────────────────────────
pub fn fn_ext_name_server_sig_algs() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"server-sig-algs".to_vec()))
}
pub fn fn_ext_val_rsa_sha2() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"rsa-sha2-256,rsa-sha2-512".to_vec()))
}

pub fn fn_puffin_banner() -> Result<String, FnError> {
    Ok("SSH-2.0-puffin\r\n".to_string())
}

// ── Out-of-spec banner / version identification-string probes ────────────────
// (hypotheses H2/H3 of `banner_probe_seed`, raised while triaging the banner
// divergence class of the differential campaigns.) Each PAIR is a wire banner (String,
// INCLUDING the CR-LF terminator, sent verbatim by `RawSshMessage::Banner`) and
// its RFC 4253 §8-canonical V_C (SshBytes, ONLY the trailing CR-LF stripped, every
// other byte kept). A probe seed sends the wire banner AND reconstructs the
// exchange hash H from the paired V_C, so a PUT completes the handshake IFF it
// binds exactly that canonical V_C. "Completes vs rejects" then answers H2, and a
// cross-PUT completion asymmetry on the control-byte variant answers H3
// (differing normalization ⇒ transcript-injection viable).

// H2 — oversized 200-byte identification line: > libssh's 127-byte cap, < wolfSSH's
// 255-byte WOLFSSH_PROTOID_LIMIT (incl. terminator). RFC 4253 §4.2 permits ≤255.
fn oversized_line() -> String {
    let mut s = String::from("SSH-2.0-puffin-");
    while s.len() < 200 {
        s.push('A');
    }
    s
}
pub fn fn_banner_wire_oversized() -> Result<String, FnError> {
    Ok(format!("{}\r\n", oversized_line()))
}
pub fn fn_vc_oversized() -> Result<VersionString, FnError> {
    Ok(VersionString::new(oversized_line().into_bytes()))
}

// H3 — embedded control byte (NUL) inside the identification line (does either
// stack truncate/strip at a control byte before binding V_C?).
pub fn fn_banner_wire_ctrl() -> Result<String, FnError> {
    Ok("SSH-2.0-pu\u{0}ffin\r\n".to_string())
}
pub fn fn_vc_ctrl() -> Result<VersionString, FnError> {
    Ok(VersionString::new(b"SSH-2.0-pu\x00ffin".to_vec()))
}

pub fn fn_placeholder_16bytes() -> Result<[u8; 16], FnError> {
    Ok([0x07u8; 16])
}

pub fn fn_placeholder_32bytes() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(vec![
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, 0x20,
    ]))
}

/// A `Vec<u8>` payload leaf for CHANNEL_DATA / CHANNEL_EXTENDED_DATA. Unlike the
/// opaque `fn_placeholder_32bytes` (a fixed `SshBytes`), this is a byte-vector
/// leaf wrapped via `fn_ssh_bytes`, giving the fuzzer a direct target: bit-level
/// havoc grows/shrinks/flips these bytes, and the DY mutator can swap the leaf
/// for any other `Vec<u8>` producer (exec payload, password, empty, …). This is
/// the entry point for fuzzing the peer's post-auth channel-data parser.
pub fn fn_channel_payload() -> Result<Vec<u8>, FnError> {
    Ok(b"puffin-channel-data-payload".to_vec())
}

// ── Channel / request type names ─────────────────────────────────────────────

pub fn fn_channel_exec() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"exec".to_vec()))
}
pub fn fn_channel_shell() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"shell".to_vec()))
}
pub fn fn_channel_pty_req() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"pty-req".to_vec()))
}

// ── Disconnect reason codes ──────────────────────────────────────────────────

pub fn fn_disconnect_reason_protocol_error() -> Result<u32, FnError> {
    Ok(2) // SSH_DISCONNECT_PROTOCOL_ERROR
}
pub fn fn_disconnect_reason_service_not_available() -> Result<u32, FnError> {
    Ok(7) // SSH_DISCONNECT_SERVICE_NOT_AVAILABLE
}

// ── Auth method_data payloads (raw bytes, RFC 4252) ──────────────────────────
//
// These produce the raw `method_data` bytes that follow the method name in
// SSH_MSG_USERAUTH_REQUEST.  They are Vec<u8> (not SshBytes) because
// method_data is not a length-prefixed string — it is the raw remainder of
// the packet whose format is method-specific.

pub fn fn_password_auth_data(password: &Vec<u8>) -> Result<Vec<u8>, FnError> {
    // RFC 4252 §8: boolean FALSE + string password
    let mut data = vec![0x00]; // change-password = false
    let len = password.len() as u32;
    data.extend_from_slice(&len.to_be_bytes());
    data.extend_from_slice(password);
    Ok(data)
}

pub fn fn_none_auth_data() -> Result<Vec<u8>, FnError> {
    // "none" method has no method_data
    Ok(vec![])
}

pub fn fn_kbdint_auth_data() -> Result<Vec<u8>, FnError> {
    // RFC 4256 §3.1: string language tag (empty: deprecated), string submethods (empty: the
    // server's choice)
    Ok(vec![0; 8])
}

/// The keyboard-interactive method data (RFC 4256 §3.1) with the given language tag and submethods
/// (Gemini audit F-10: the DY mutations could build only empty ones).
pub fn fn_kbdint_auth_data_with(
    language: &Vec<u8>,
    submethods: &Vec<u8>,
) -> Result<Vec<u8>, FnError> {
    let mut data = Vec::new();
    for field in [language, submethods] {
        data.extend_from_slice(&(field.len() as u32).to_be_bytes());
        data.extend_from_slice(field);
    }
    Ok(data)
}

// ── TCP/IP forwarding names + payloads (RFC 4254 §7; issue #1047 items 2-4) ──
//
// Global-request / channel-type NAME atoms and their type-specific payload
// builders (string/uint32 fields per RFC 4254 §7.1/§7.2). Let a seed drive the
// forwarding surface: `tcpip-forward` (request a remote forward) and the
// `direct-tcpip` / `forwarded-tcpip` channel opens — the paths issue #1047 items
// 2-4 concern (channels/requests accepted without a role guard or a matching
// prior forward request).

pub fn fn_request_tcpip_forward() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"tcpip-forward".to_vec()))
}
pub fn fn_request_cancel_tcpip_forward() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"cancel-tcpip-forward".to_vec()))
}
/// A global request name no stack recognises. RFC 4254 §4: a recipient that does
/// not recognise a want_reply request MUST answer REQUEST_FAILURE — an honest
/// request/response round-trip on every stack. (Deliberately NOT a real vendor
/// extension such as keepalive@openssh.com: libssh answers that with
/// REQUEST_SUCCESS and wolfSSH with REQUEST_FAILURE, a benign policy difference.)
pub fn fn_request_unknown() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"unknown-request@puffin".to_vec()))
}
pub fn fn_channel_type_direct_tcpip() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"direct-tcpip".to_vec()))
}
pub fn fn_channel_type_forwarded_tcpip() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"forwarded-tcpip".to_vec()))
}

fn ssh_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// RFC 4254 §7.1 `tcpip-forward` request data: string address-to-bind, uint32 port.
pub fn fn_tcpip_forward_data(bind_addr: &SshBytes, port: &u32) -> Result<Vec<u8>, FnError> {
    let mut d = Vec::new();
    ssh_string(&mut d, &bind_addr.0);
    d.extend_from_slice(&port.to_be_bytes());
    Ok(d)
}

/// RFC 4254 §7.2 `direct-tcpip` channel data: string host-to-connect, uint32 port,
/// string originator-IP, uint32 originator-port.
pub fn fn_direct_tcpip_data(
    host: &SshBytes,
    port: &u32,
    orig_ip: &SshBytes,
    orig_port: &u32,
) -> Result<Vec<u8>, FnError> {
    let mut d = Vec::new();
    ssh_string(&mut d, &host.0);
    d.extend_from_slice(&port.to_be_bytes());
    ssh_string(&mut d, &orig_ip.0);
    d.extend_from_slice(&orig_port.to_be_bytes());
    Ok(d)
}

/// RFC 4254 §7.2 `forwarded-tcpip` channel data: string connected-address, uint32
/// port, string originator-IP, uint32 originator-port. (Sent by a server that
/// accepted a `tcpip-forward`; issue #1047 item 2 concerns a client/peer that
/// opens one WITHOUT a matching prior request.)
pub fn fn_forwarded_tcpip_data(
    conn_addr: &SshBytes,
    port: &u32,
    orig_ip: &SshBytes,
    orig_port: &u32,
) -> Result<Vec<u8>, FnError> {
    let mut d = Vec::new();
    ssh_string(&mut d, &conn_addr.0);
    d.extend_from_slice(&port.to_be_bytes());
    ssh_string(&mut d, &orig_ip.0);
    d.extend_from_slice(&orig_port.to_be_bytes());
    Ok(d)
}

/// A plausible bind/host address atom for forwarding payloads.
pub fn fn_addr_localhost() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(b"127.0.0.1".to_vec()))
}

/// A VALID SSH port (22) for forwarding payloads. Distinct from `fn_u32_0x10000`
/// (65536), which is OUT of the 0-65535 range and gets truncated inconsistently
/// across stacks (libssh's reply API is uint16), manufacturing a spurious
/// port-mismatch divergence. Use this for the authorized forward.
pub fn fn_port_ssh() -> Result<u32, FnError> {
    Ok(22)
}

// ── Modular-DH (KEXDH_INIT) exponent values (issue #1047 item 1) ─────────────
//
// RFC 4253 §8: for a diffie-hellman-group KEX, the client's exchange value `e`
// MUST be in [1, p-1]; out-of-range values MUST NOT be accepted and the exchange
// MUST fail. These produce the `e` field (the mpint CONTENT bytes; the message
// codec adds the uint32 length prefix) so a seed can send a KEXDH_INIT with an
// out-of-range `e` and compare how each stack validates it. wolfSSL enforces the
// stricter [2, p-2] (so 0 and 1 are both rejected there).

/// e = 0 (mpint zero = empty). Below RFC's [1, p-1] -> MUST be rejected.
pub fn fn_dh_exponent_zero() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(Vec::new()))
}
/// e = 1. RFC-boundary (in [1, p-1]) but below wolfSSL's [2, p-2] -> a stack that
/// checks range rejects it, a lax one computes a reply.
pub fn fn_dh_exponent_one() -> Result<SshBytes, FnError> {
    Ok(SshBytes::new(vec![0x01]))
}
/// e ≈ 2^2048 - 1 (256×0xff, 0x00-prefixed to stay a positive mpint). Larger than
/// the group-14 prime p (which is < 2^2048), so e ≥ p -> out of range, MUST fail.
pub fn fn_dh_exponent_huge() -> Result<SshBytes, FnError> {
    let mut v = vec![0x00];
    v.extend(std::iter::repeat(0xffu8).take(256));
    Ok(SshBytes::new(v))
}

/// RFC 4252 §8 password-CHANGE request: boolean TRUE + string old-password +
/// string new-password. This is the `SSH_MSG_USERAUTH_REQUEST "password" TRUE ...`
/// form a client sends to change an expired password. Probes issue #1047 item 6:
/// a server that treats the change-request as an ordinary password auth (ignoring
/// the extra new-password field / not routing to a password-change handler)
/// diverges from one that handles or rejects it per the RFC. Pair with
/// `fn_user_auth_request(.., fn_method_password, fn_password_change_auth_data(..))`.
pub fn fn_password_change_auth_data(
    old_password: &Vec<u8>,
    new_password: &Vec<u8>,
) -> Result<Vec<u8>, FnError> {
    // boolean TRUE (change-password) + string old + string new
    let mut data = vec![0x01];
    for pw in [old_password, new_password] {
        data.extend_from_slice(&(pw.len() as u32).to_be_bytes());
        data.extend_from_slice(pw);
    }
    Ok(data)
}

// ── Extra scalar / edge-case atoms ───────────────────────────────────────────
//
// More alternatives per field so DY mutations have meaningful values to splice
// in (empty / oversized / boundary), not just the single value the seeds need.

pub fn fn_cookie_zeros() -> Result<[u8; 16], FnError> {
    Ok([0u8; 16])
}
pub fn fn_cookie_ff() -> Result<[u8; 16], FnError> {
    Ok([0xffu8; 16])
}
pub fn fn_username_empty() -> Result<Username, FnError> {
    Ok(Username::new(Vec::new()))
}
pub fn fn_username_root() -> Result<Username, FnError> {
    Ok(Username::new(b"root".to_vec()))
}
/// An oversized user name (300 bytes) for length / buffer-handling exploration.
pub fn fn_username_long() -> Result<Username, FnError> {
    Ok(Username::new(vec![b'A'; 300]))
}
pub fn fn_password_empty() -> Result<Vec<u8>, FnError> {
    Ok(Vec::new())
}
pub fn fn_password_long() -> Result<Vec<u8>, FnError> {
    Ok(vec![b'p'; 512])
}

// ── Identities B and C ───────────────────────────────────────────────────────
//
// The attacker's accounts (hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md): one the server allow-list
// authorizes, one it does not. The fuzzer swaps a username / pubkey blob / signature / password
// across the identities, the honest one's public data included, to try to make a stack authenticate
// the wrong pairing. Their keys are in fn_crypto.rs. (Method data is raw bytes, not an SSH string,
// so the passwords are Vec<u8>.)
pub fn fn_username_attacker_authorized() -> Result<Username, FnError> {
    Ok(Username::new(b"userAttackerAuthorized".to_vec()))
}
pub fn fn_password_attacker_authorized() -> Result<Vec<u8>, FnError> {
    Ok(b"passwordAttackerAuthorized".to_vec())
}
pub fn fn_username_attacker_unauthorized() -> Result<Username, FnError> {
    Ok(Username::new(b"userAttackerUnauthorized".to_vec()))
}
pub fn fn_password_attacker_unauthorized() -> Result<Vec<u8>, FnError> {
    Ok(b"passwordAttackerUnauthorized".to_vec())
}

/// A channel payload of exactly `len` bytes (capped at 1 MiB so a mutated length
/// cannot exhaust memory). Sized from a peer's advertised limits, e.g.
/// `fn_channel_send_budget`, to exercise its window / packet-size accounting at
/// the boundary.
pub fn fn_bytes_of_len(len: &u32) -> Result<Vec<u8>, FnError> {
    const CAP: u32 = 1 << 20;
    Ok(vec![b'd'; (*len).min(CAP) as usize])
}

/// `rsa-sha2-256` as the algorithm of a publickey USERAUTH_REQUEST. It is a symbol of its own,
/// not `fn_algo_rsa_sha2_256`, because a DY mutation at `Global` scope replaces every equal term of
/// the trace: with one shared symbol, editing the KEXINIT's host-key list would also change the
/// algorithm of the authentication and make it fail.
pub fn fn_userauth_algo_rsa_sha2_256() -> Result<AlgoName, FnError> {
    Ok(AlgoName::new(b"rsa-sha2-256".to_vec()))
}

/// RFC 4252 §7 publickey method_data WITHOUT signature (the "is this key
/// acceptable?" query the server answers with USERAUTH_PK_OK):
///   boolean FALSE
///   string  public key algorithm name
///   string  public key blob
pub fn fn_publickey_query_data(
    algorithm: &AlgoName,
    pubkey_blob: &SshPublicKeyBlob,
) -> Result<Vec<u8>, FnError> {
    let mut data = vec![0x00]; // has-signature = FALSE
    for s in [&algorithm.0[..], &pubkey_blob.0[..]] {
        data.extend_from_slice(&(s.len() as u32).to_be_bytes());
        data.extend_from_slice(s);
    }
    Ok(data)
}

/// RFC 4252 §7 publickey method_data, WITH signature:
///   boolean TRUE
///   string  public key algorithm name
///   string  public key blob
///   string  signature  (= string signature algorithm name || string raw signature)
///
/// The two names are separate arguments: a request whose signature names another algorithm
/// than the one it announces is a DY term.
pub fn fn_publickey_auth_data(
    algorithm: &AlgoName,
    pubkey_blob: &SshPublicKeyBlob,
    signature_algorithm: &AlgoName,
    signature_raw: &SshBytes,
) -> Result<Vec<u8>, FnError> {
    fn push_str(buf: &mut Vec<u8>, s: &[u8]) {
        buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
        buf.extend_from_slice(s);
    }
    let mut data = vec![0x01]; // has-signature = TRUE
    push_str(&mut data, &algorithm.0);
    push_str(&mut data, &pubkey_blob.0);
    // The signature field is itself an SSH string wrapping [algo][raw sig].
    let mut sig_blob = Vec::new();
    push_str(&mut sig_blob, &signature_algorithm.0);
    push_str(&mut sig_blob, &signature_raw.0);
    push_str(&mut data, &sig_blob);
    Ok(data)
}

/// The method data of a signed host-bound publickey request (OpenSSH `PROTOCOL` §2.5): the
/// publickey fields, then the server host key `host_key` (K_S, already an SSH string), then the
/// signature.
pub fn fn_publickey_hostbound_auth_data(
    algorithm: &AlgoName,
    pubkey_blob: &SshPublicKeyBlob,
    host_key: &SshBytes,
    signature_algorithm: &AlgoName,
    signature_raw: &SshBytes,
) -> Result<Vec<u8>, FnError> {
    fn push_str(buf: &mut Vec<u8>, s: &[u8]) {
        buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
        buf.extend_from_slice(s);
    }
    let mut data = vec![0x01]; // has-signature = TRUE
    push_str(&mut data, &algorithm.0);
    push_str(&mut data, &pubkey_blob.0);
    data.extend_from_slice(&host_key.0);
    let mut sig_blob = Vec::new();
    push_str(&mut sig_blob, &signature_algorithm.0);
    push_str(&mut sig_blob, &signature_raw.0);
    push_str(&mut data, &sig_blob);
    Ok(data)
}

// ── Exec command payload (raw bytes for ChannelRequest with type "exec") ─────

pub fn fn_exec_payload(command: &SshBytes) -> Result<Vec<u8>, FnError> {
    // RFC 4254 §6.5: the exec request data is a single SSH string (command)
    let mut data = Vec::new();
    let len = command.0.len() as u32;
    data.extend_from_slice(&len.to_be_bytes());
    data.extend_from_slice(&command.0);
    Ok(data)
}
