use std::cell::RefCell;
use std::collections::HashSet;
use std::ffi::CString;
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
    TLS_CODEPOINT_LIST, TLS_PUT_INTERFACE, TLS_VERSION,
};
use crate::static_certs::{ALICE_CERT, ALICE_PRIVATE_KEY, BOB_CERT, BOB_PRIVATE_KEY, EVE_CERT};
use crate::tls::rustls::msgs::deframer::MessageDeframer;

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
        let server_cert = pem!(ALICE_CERT);
        let server_pkey = pem!(ALICE_PRIVATE_KEY);
        let client_cert = pem!(BOB_CERT);
        let client_pkey = pem!(BOB_PRIVATE_KEY);
        let other_cert = pem!(EVE_CERT);

        let server_store = [&client_cert as *const _, &other_cert];
        let client_store = [&server_cert as *const _, &other_cert];
        let protocol_config = &config.descriptor.protocol_config;
        let suites13 = effective_list::<CipherSuites13>(&protocol_config.cipher_suites_tls13)
            .unwrap_or_default();
        let suites12 = effective_list::<CipherSuites12>(&protocol_config.cipher_suites_tls12)
            .unwrap_or_default();
        // the names of the TLS 1.2 suites in both forms: some libraries know one of them only
        let names12 = format!("{}:{}", names(&suites12, false), names(&suites12, true));
        let ciphers_tls13 = CString::new(names(&suites13, false)).unwrap();
        let ciphers_tls12 = CString::new(names12.clone()).unwrap();
        let ciphers_tlsboth =
            CString::new(format!("{}:{}", names(&suites13, false), names12)).unwrap();
        let groups = effective_list::<Groups>(&protocol_config.groups)
            .map(|groups| CString::new(names(&groups, true)).unwrap());
        let sigalgs = effective_list::<SignatureSchemes>(&protocol_config.signature_schemes)
            .map(|schemes| CString::new(names(&schemes, true)).unwrap());
        let lists = CodePointLists::of(protocol_config);

        let descriptor = match config.descriptor.protocol_config.typ {
            AgentType::Server => make_descriptor(
                &config,
                &server_cert,
                &server_pkey,
                &server_store,
                &ciphers_tls13,
                &ciphers_tls12,
                &ciphers_tlsboth,
                &groups,
                &sigalgs,
                &lists,
            ),
            AgentType::Client => make_descriptor(
                &config,
                &client_cert,
                &client_pkey,
                &client_store,
                &ciphers_tls13,
                &ciphers_tls12,
                &ciphers_tlsboth,
                &groups,
                &sigalgs,
                &lists,
            ),
        };

        let c_agent = unsafe { (put.interface.create.unwrap())(&descriptor as *const _) };
        if c_agent.is_null() {
            return Err(Error::Put("C agent creation failed".to_owned()));
        }

        let mut agent = Self {
            put: put.clone(),
            config,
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

            let claimer = make_claimer(move |claim: Claim| {
                if let Some(data) = claims_helpers::to_claim_data(claim) {
                    claims.deref_borrow_mut().claim_sized(TlsClaim {
                        agent_name,
                        origin,
                        config_version,
                        data,
                        step: None,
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
}

impl CodePointLists {
    fn of(config: &TLSDescriptorConfig) -> Self {
        Self {
            cipher_suites_tls13: CodePoints::of::<CipherSuites13>(&config.cipher_suites_tls13),
            cipher_suites_tls12: CodePoints::of::<CipherSuites12>(&config.cipher_suites_tls12),
            groups: CodePoints::of::<Groups>(&config.groups),
            signature_schemes: CodePoints::of::<SignatureSchemes>(&config.signature_schemes),
        }
    }
}

/// The names of `values` separated by `:`: their aliases if `alias` and they have one, their IANA
/// names otherwise.
fn names<T: CodePoint>(values: &[T], alias: bool) -> String {
    values
        .iter()
        .filter_map(|v| v.row())
        .map(|row| {
            let name = if alias { row.alias.unwrap_or(row.name) } else { row.name };
            name.to_string_lossy().into_owned()
        })
        .collect::<Vec<_>>()
        .join(":")
}

fn make_descriptor(
    config: &TlsPutConfig,
    cert: *const PEM,
    pkey: *const PEM,
    store: &[*const PEM],
    ciphers_tls13: &CString,
    ciphers_tls12: &CString,
    ciphers_tlsboth: &CString,
    groups: &Option<CString>,
    sigalgs: &Option<CString>,
    lists: &CodePointLists,
) -> TLS_AGENT_DESCRIPTOR {
    // eprintln!("{:?}", cert);
    // eprintln!("{:?}", pkey);
    // for pem in store.iter() {
    //     eprintln!("store cert pem ptr: {:?}", pem);
    // }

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
        cipher_string_tls13: ciphers_tls13.as_ptr(),
        cipher_string_tls12: ciphers_tls12.as_ptr(),
        cipher_string_tlsboth: ciphers_tlsboth.as_ptr(),
        group_list: if let Some(group_list) = groups {
            group_list.as_ref().as_ptr()
        } else {
            std::ptr::null()
        },
        sigalgs_list: if let Some(sigalgs_list) = sigalgs {
            sigalgs_list.as_ref().as_ptr()
        } else {
            std::ptr::null()
        },

        cipher_suites_tls13: lists.cipher_suites_tls13.c(),
        cipher_suites_tls12: lists.cipher_suites_tls12.c(),
        groups: lists.groups.c(),
        signature_schemes: lists.signature_schemes.c(),

        cert,
        pkey,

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
