use std::cell::RefCell;
use std::collections::HashSet;
use std::io::Read;
use std::rc::Rc;

use puffin::agent::AgentDescriptor;
use puffin::algebra::dynamic_function::TypeShape;
use puffin::claims::GlobalClaimList;
use puffin::error::Error;
use puffin::harness::{to_string, CError};
use puffin::protocol::{OpaqueProtocolMessageFlight, ProtocolBehavior, ProtocolMessageDeframer};
use puffin::put::{Put, PutOptions};
use puffin::put_registry::Factory;
use puffin::stream::Stream;
use security_claims::Claim;

use crate::claims::TlsClaim;
use crate::config::options::{effective_list, CodePoint};
use crate::config::{
    CipherSuites12, CipherSuites13, Groups, ListSetting, ListSpec, SignatureSchemes,
};
use crate::protocol::{
    AgentType, OpaqueMessageFlight, TLSDescriptorConfig, TLSProtocolBehavior, TLSProtocolTypes,
    TLSVersion,
};
use crate::put_registry::bindings::{
    AGENT, CLAIMER_CB, PEM, TLS_AGENT_DESCRIPTOR, TLS_AGENT_ROLE, TLS_CODEPOINT,
    TLS_CODEPOINT_LIST, TLS_CREDENTIAL, TLS_CREDENTIAL_LIST, TLS_DN_LIST, TLS_PSK, TLS_PSK_LIST,
    TLS_PUT_INTERFACE, TLS_VERSION,
};
use crate::tls::conversation::Expectations;
use crate::tls::crypto::hash::HashAlg;
use crate::tls::rustls::msgs::deframer::MessageDeframer;
use crate::{identities, psks};

/// Static configuration for creating a new agent state for the PUT
#[derive(Clone, Debug)]
pub struct TlsPutConfig {
    pub descriptor: AgentDescriptor<TLSDescriptorConfig>,
    pub claims: GlobalClaimList<TlsClaim>,
    pub authenticate_peer: bool,
    pub extract_deferred: Rc<RefCell<Option<TypeShape<TLSProtocolTypes>>>>,
    pub use_clear: bool,
}

impl TlsPutConfig {
    pub fn new(
        agent_descriptor: &AgentDescriptor<TLSDescriptorConfig>,
        claims: &GlobalClaimList<<TLSProtocolBehavior as ProtocolBehavior>::Claim>,
        options: &PutOptions,
    ) -> TlsPutConfig {
        let use_clear = options
            .get_option("use_clear")
            .map(|value| value.parse().unwrap_or(false))
            .unwrap_or(false);

        TlsPutConfig {
            descriptor: agent_descriptor.clone(),
            claims: claims.clone(),
            authenticate_peer: agent_descriptor.protocol_config.typ == AgentType::Client
                && agent_descriptor.protocol_config.server_authentication
                || agent_descriptor.protocol_config.typ == AgentType::Server
                    && agent_descriptor.protocol_config.client_authentication,
            extract_deferred: Rc::new(RefCell::new(None)),
            use_clear,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CPut {
    name: String,
    harness_version: String,
    library_version: String,
    capabilities: HashSet<String>,
    interface: TLS_PUT_INTERFACE,
}

impl CPut {
    pub fn new(
        name: impl Into<String>,
        harness_version: impl Into<String>,
        library_version: impl Into<String>,
        capabilities: HashSet<String>,
        interface: TLS_PUT_INTERFACE,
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

impl Factory<TLSProtocolBehavior> for CPut {
    fn create(
        &self,
        agent_descriptor: &AgentDescriptor<TLSDescriptorConfig>,
        claims: &GlobalClaimList<<TLSProtocolBehavior as ProtocolBehavior>::Claim>,
        options: &PutOptions,
    ) -> Result<Box<dyn Put<TLSProtocolBehavior>>, Error> {
        Ok(Box::new(CAgent::new(
            self,
            TlsPutConfig::new(agent_descriptor, claims, options),
        )?))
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

    fn rng_reseed(&self) {
        if self.interface.rng_reseed.is_none() {
            log::debug!("[RNG] reseed failed ({}): not supported", self.name());
            return;
        }

        const DEFAULT_SEED: [u8; 8] = 42u64.to_le().to_ne_bytes();

        log::debug!("[RNG] reseed ({})", self.name());
        unsafe {
            (self.interface.rng_reseed.unwrap())(DEFAULT_SEED.as_ptr(), DEFAULT_SEED.len());
        }
    }

    fn supports(&self, capability: &str) -> bool {
        self.capabilities.contains(capability)
    }

    fn catalogue(&self) -> Option<puffin::catalogue::PutCatalogue> {
        crate::put_registry::catalogue_states()
            .into_iter()
            .find(|(name, _, _)| *name == self.name)
            .map(|(_, state, instrumentation)| {
                puffin::catalogue::PutCatalogue::from_bundle(state, instrumentation)
            })
    }

    fn clone_factory(&self) -> Box<dyn Factory<TLSProtocolBehavior>> {
        Box::new(self.clone())
    }
}

pub struct CAgent {
    put: CPut,
    config: TlsPutConfig,
    /// What the agent expects of its handshakes, carried by its claims (the security policy).
    expectations: Rc<Expectations>,
    deframer: MessageDeframer,
    c_agent: AGENT,
}

macro_rules! pem {
    ($pemder:expr) => {
        PEM {
            bytes: $pemder.0.as_ptr(),
            length: $pemder.0.len(),
        }
    };
}

macro_rules! ccall {
    ( $put:expr, $function_name:ident ) => {
        ($put.interface.agent_interface.$function_name.unwrap())()
    };
    ( $put:expr, $function_name:ident, $($arg:expr),*) => {
        ($put.interface.agent_interface.$function_name.unwrap())($($arg),*)
    };
}

macro_rules! take_res {
    ($call:expr) => {
        *unsafe { Box::from_raw($call as *mut Result<String, CError>) }
    };
}

macro_rules! r_ccall {
    ( $put:expr, $function_name:ident ) => {
        take_res!(ccall!($put, $function_name))
    };
    ( $put:expr, $function_name:ident, $($arg:expr),*) => {
        take_res!(ccall!($put, $function_name, $($arg),*))
    };
}

impl CAgent {
    fn new(put: &CPut, config: TlsPutConfig) -> Result<Self, Error> {
        // the identity and the trust store the configuration gives, those the policy expects
        let protocol_config = &config.descriptor.protocol_config;
        let (_, left_out) = identities::effective_identities(protocol_config, |c| put.supports(c));
        if !left_out.is_empty() {
            log::warn!(
                "agent {}: the PUT holds one credential{}: identities {left_out:?} left out",
                config.descriptor.name,
                if put.supports("multiple_credentials") {
                    " per type of key"
                } else {
                    ""
                }
            );
        }
        let files = identities::own_files(protocol_config, |c| put.supports(c));
        let pems: Vec<(PEM, PEM)> = files
            .iter()
            .map(|f| (pem!(f.certificate), pem!(f.private_key)))
            .collect();
        // the certificates each credential sends after its own
        let chain_setting = protocol_config.chain;
        let chains: Vec<Vec<PEM>> = files
            .iter()
            .map(|f| {
                identities::chain_of(f.identity, chain_setting)
                    .into_iter()
                    .filter_map(identities::files_of)
                    .map(|c| pem!(c.certificate))
                    .collect()
            })
            .collect();
        let credentials: Vec<TLS_CREDENTIAL> = files
            .iter()
            .zip(&pems)
            .zip(&chains)
            .map(|((f, (cert, key)), chain)| TLS_CREDENTIAL {
                identity: f.identity.code(),
                key_type: identities::key_slot(f.identity).code(),
                cert: cert as *const _,
                key: key as *const _,
                chain: chain.as_ptr(),
                chain_length: chain.len(),
            })
            .collect();
        let subjects: Vec<Vec<u8>> = match &protocol_config.certificate_authorities {
            ListSetting::Explicit(list) => list
                .iter()
                .filter_map(|id| identities::files_of(*id))
                .filter_map(|f| identities::subject_of(f.certificate.1).map(<[u8]>::to_vec))
                .collect(),
            ListSetting::Default => vec![],
        };
        let subject_pems: Vec<PEM> = subjects
            .iter()
            .map(|s| PEM {
                bytes: s.as_ptr(),
                length: s.len(),
            })
            .collect();
        let authorities = TLS_DN_LIST {
            is_set: matches!(
                protocol_config.certificate_authorities,
                ListSetting::Explicit(_)
            ),
            items: subject_pems.as_ptr(),
            length: subject_pems.len(),
        };
        let trusted: Vec<PEM> = identities::trusted_certificates(protocol_config)
            .into_iter()
            .map(|c| pem!(c))
            .collect();
        let store: Vec<*const PEM> = trusted.iter().map(|c| c as *const _).collect();
        let psks: Vec<TLS_PSK> = psks::effective_psks(protocol_config, |c| put.supports(c))
            .into_iter()
            .map(|p| TLS_PSK {
                id: p.id.code(),
                identity: p.identity.as_ptr(),
                identity_len: p.identity.len(),
                key: p.key.as_ptr(),
                key_len: p.key.len(),
                hash: match p.hash {
                    HashAlg::Sha384 => 1,
                    _ => 0,
                },
                imported: p.imported,
            })
            .collect();
        let configured_psks = psks::configured_psks(protocol_config).len();
        if psks.len() < configured_psks {
            log::warn!(
                "agent {}: the PUT holds {} of the {configured_psks} external PSKs of its \
                 configuration",
                config.descriptor.name,
                psks.len()
            );
        }
        let lists = CodePointLists::of(protocol_config);
        let expectations = Rc::new(Expectations::of(protocol_config, |c| put.supports(c)));

        let descriptor = make_descriptor(&config, &credentials, &store, &lists, authorities, &psks);

        let c_agent = unsafe { (put.interface.create.unwrap())(&descriptor as *const _) };
        if c_agent.is_null() {
            return Err(Error::Put("C agent creation failed".to_owned()));
        }

        let mut agent = Self {
            put: put.clone(),
            config,
            expectations,
            deframer: MessageDeframer::new(),
            c_agent,
        };

        agent.register_claimer();

        Ok(agent)
    }

    fn register_claimer(&mut self) {
        unsafe {
            use crate::claims::claims_helpers;

            let claims = self.config.claims.clone();
            let config_version = self.config.descriptor.protocol_config.tls_version;
            let origin = self.config.descriptor.protocol_config.typ;
            let agent_name = self.config.descriptor.name;
            let expectations = self.expectations.clone();
            // a claimer is registered for each connection (a new agent, a reset agent): its
            // number is the number of claims of the execution so far, the same in every execution
            let connection = claims.deref_borrow().slice().len() as u64;

            let claimer = make_claimer(move |claim: Claim| {
                if let Some(data) = claims_helpers::to_claim_data(claim) {
                    claims.deref_borrow_mut().claim_sized(TlsClaim {
                        agent_name,
                        origin,
                        config_version,
                        data,
                        step: None,
                        expectations: expectations.clone(),
                        connection,
                    })
                }
            });

            ccall!(
                self.put,
                register_claimer,
                self.c_agent,
                &claimer as *const _
            );
        }
    }
}

impl Put<TLSProtocolBehavior> for CAgent {
    fn progress(&mut self) -> Result<(), Error> {
        r_ccall!(self.put, progress, self.c_agent)?;
        Ok(())
    }

    fn reset(&mut self, new_name: puffin::agent::AgentName) -> Result<(), Error> {
        self.config.descriptor.name = new_name;
        r_ccall!(
            self.put,
            reset,
            self.c_agent,
            new_name.into(),
            self.config.use_clear as u8
        )?;
        self.register_claimer();
        Ok(())
    }

    fn descriptor(&self) -> &AgentDescriptor<TLSDescriptorConfig> {
        &self.config.descriptor
    }

    fn describe_state(&self) -> String {
        unsafe { to_string(ccall!(self.put, describe_state, self.c_agent)) }
    }

    fn is_state_successful(&self) -> bool {
        unsafe { ccall!(self.put, is_state_successful, self.c_agent) }
    }

    fn shutdown(&mut self) -> String {
        todo!()
    }

    fn version() -> String
    where
        Self: Sized,
    {
        todo!()
    }
}

impl Stream<TLSProtocolBehavior> for CAgent {
    fn add_to_inbound(&mut self, message: &puffin::algebra::ConcreteMessage) {
        let mut written = 0usize;
        let result = r_ccall!(
            self.put,
            add_inbound,
            self.c_agent,
            message.as_ptr(),
            message.len(),
            &mut written as *mut usize
        );

        if let Err(cerror) = result {
            log::error!("C PUT agent add_to_inbound() failed: {}", cerror.reason);
        }
    }

    fn take_message_from_outbound(
        &mut self,
        output_flight: &mut Option<
            <TLSProtocolBehavior as ProtocolBehavior>::OpaqueProtocolMessageFlight,
        >,
    ) -> Result<(), Error> {
        let mut flight = OpaqueMessageFlight::new();
        loop {
            if let Some(opaque_message) = self.deframer.pop_frame() {
                flight.push(opaque_message);
            } else {
                let mut reader = CReader {
                    put: &self.put,
                    c_agent: self.c_agent,
                };

                match self.deframer.read(&mut reader) {
                    Ok(v) => {
                        if v == 0 {
                            break;
                        }
                    }
                    Err(err) => match err.kind() {
                        std::io::ErrorKind::WouldBlock => {
                            // This is not a hard error. It just means we will should read again
                            // from the TCPStream in the next steps.
                            break;
                        }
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
        unsafe {
            ccall!(self.put, destroy, self.c_agent);
        }
    }
}

/// A list of values of the configuration as the harness receives it (see `TLS_CODEPOINT_LIST`):
/// it owns the items the C list points to.
struct CodePoints {
    is_set: bool,
    items: Vec<TLS_CODEPOINT>,
}

impl CodePoints {
    fn of<S: ListSpec>(setting: &ListSetting<S::Value>) -> Self {
        match effective_list::<S>(setting) {
            None => Self {
                is_set: false,
                items: vec![],
            },
            Some(values) => Self {
                is_set: true,
                items: values
                    .iter()
                    .map(|value| {
                        let row = value.row();
                        TLS_CODEPOINT {
                            id: value.code(),
                            name: row.map_or(std::ptr::null(), |r| r.name.as_ptr()),
                            alias: row
                                .and_then(|r| r.alias)
                                .map_or(std::ptr::null(), |a| a.as_ptr()),
                        }
                    })
                    .collect(),
            },
        }
    }

    fn c(&self) -> TLS_CODEPOINT_LIST {
        TLS_CODEPOINT_LIST {
            is_set: self.is_set,
            items: self.items.as_ptr(),
            length: self.items.len(),
        }
    }
}

/// The lists of values of a configuration, as the harness receives them.
struct CodePointLists {
    cipher_suites_tls13: CodePoints,
    cipher_suites_tls12: CodePoints,
    groups: CodePoints,
    signature_schemes: CodePoints,
    signature_schemes_cert: CodePoints,
}

impl CodePointLists {
    fn of(config: &TLSDescriptorConfig) -> Self {
        Self {
            cipher_suites_tls13: CodePoints::of::<CipherSuites13>(&config.cipher_suites_tls13),
            cipher_suites_tls12: CodePoints::of::<CipherSuites12>(&config.cipher_suites_tls12),
            groups: CodePoints::of::<Groups>(&config.groups),
            signature_schemes: CodePoints::of::<SignatureSchemes>(&config.signature_schemes),
            signature_schemes_cert: CodePoints::of::<SignatureSchemes>(
                &config.signature_schemes_cert,
            ),
        }
    }
}

fn make_descriptor(
    config: &TlsPutConfig,
    credentials: &[TLS_CREDENTIAL],
    store: &[*const PEM],
    lists: &CodePointLists,
    certificate_authorities: TLS_DN_LIST,
    psks: &[TLS_PSK],
) -> TLS_AGENT_DESCRIPTOR {
    TLS_AGENT_DESCRIPTOR {
        name: config.descriptor.name.into(),
        role: match config.descriptor.protocol_config.typ {
            AgentType::Client => TLS_AGENT_ROLE::CLIENT,
            AgentType::Server => TLS_AGENT_ROLE::SERVER,
        },
        tls_version: match config.descriptor.protocol_config.tls_version {
            TLSVersion::V1_3 => TLS_VERSION::V1_3,
            TLSVersion::V1_2 => TLS_VERSION::V1_2,
            TLSVersion::Both => TLS_VERSION::Both,
        },
        client_authentication: config.descriptor.protocol_config.client_authentication,
        server_authentication: config.descriptor.protocol_config.server_authentication,
        cipher_suites_tls13: lists.cipher_suites_tls13.c(),
        cipher_suites_tls12: lists.cipher_suites_tls12.c(),
        groups: lists.groups.c(),
        signature_schemes: lists.signature_schemes.c(),
        max_fragment_length: config
            .descriptor
            .protocol_config
            .max_fragment_length
            .map_or(0, |mfl| mfl.get_u8()),
        max_send_fragment: config.descriptor.protocol_config.max_send_fragment.bytes(),
        close_notify: config.descriptor.protocol_config.close_notify.code(),
        security_level: config.descriptor.protocol_config.security_level.code(),
        credentials: TLS_CREDENTIAL_LIST {
            items: credentials.as_ptr(),
            length: credentials.len(),
        },
        signature_schemes_cert: lists.signature_schemes_cert.c(),
        certificate_authorities,
        issuer_matching: config.descriptor.protocol_config.issuer_matching.code(),
        extended_master_secret: config
            .descriptor
            .protocol_config
            .extended_master_secret
            .code(),
        dh_parameters: config.descriptor.protocol_config.dh_parameters.code(),
        encrypt_then_mac: config.descriptor.protocol_config.encrypt_then_mac.code(),
        truncated_hmac: config.descriptor.protocol_config.truncated_hmac.code(),
        client_certificate_policy: config
            .descriptor
            .protocol_config
            .client_certificate_policy
            .code(),
        external_psks: TLS_PSK_LIST {
            items: psks.as_ptr(),
            length: psks.len(),
        },
        psk_modes: config.descriptor.protocol_config.psk_modes.code(),
        partial_chain: config.descriptor.protocol_config.partial_chain.code(),
        verify_depth: config.descriptor.protocol_config.verify_depth.code(),

        store: store.as_ptr(),
        store_length: store.len() as libc::size_t,
    }
}

extern "C" fn notify(ctx: *mut libc::c_void, c: *mut Claim) {
    if c.is_null() || ctx.is_null() {
        return;
    }

    let c = unsafe { *c };
    let callback: &mut Box<dyn FnMut(Claim)> =
        unsafe { &mut *(ctx as *mut std::boxed::Box<dyn FnMut(Claim)>) };

    callback(c);
}

extern "C" fn destroy(ctx: *mut libc::c_void) {
    let _: Box<Box<dyn FnMut(Claim)>> = unsafe { Box::from_raw(ctx as *mut _) };
}

fn make_claimer<F>(callback: F) -> CLAIMER_CB
where
    F: FnMut(Claim) + 'static,
{
    let cb: Box<Box<dyn FnMut(Claim)>> = Box::new(Box::new(callback));

    CLAIMER_CB {
        context: Box::into_raw(cb) as *mut _,
        notify: Some(notify),
        destroy: Some(destroy),
    }
}

struct CReader<'a> {
    put: &'a CPut,
    c_agent: AGENT,
}

impl<'a> Read for CReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut readbytes = 0usize as libc::size_t;

        let result = r_ccall!(
            self.put,
            take_outbound,
            self.c_agent,
            buf.as_mut_ptr(),
            buf.len(),
            &mut readbytes
        );

        match result {
            Ok(_) => Ok(readbytes),
            Err(cerror) => Err(cerror.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::config::Declared;
    use crate::protocol::TLSDescriptorConfig;
    use crate::put_registry::bindings::PUFFIN_TLS_DESCRIPTOR_OPTIONS;

    /// Every option the declaration passes to the harness is counted in `tls.h`: an option added
    /// to the declaration needs its field in `TLS_AGENT_DESCRIPTOR` (and `put.rs` cannot build the
    /// descriptor without filling it), and the count makes every harness say it handles it.
    #[test]
    fn the_options_passed_to_the_harness_are_those_tls_h_counts() {
        let passed = TLSDescriptorConfig::options_info()
            .iter()
            .filter(|o| o.in_c)
            .count();
        assert_eq!(passed, PUFFIN_TLS_DESCRIPTOR_OPTIONS as usize);
    }
}
