use serde_json::Value;
use std::env;
use std::sync::{Arc, Mutex};

use puffin::agent::AgentDescriptor;
use puffin::claims::GlobalClaimList;
use puffin::error::Error as PuffinError;
use puffin::protocol::ProtocolBehavior;
use puffin::put::Put;
use puffin::put::{PutDescriptor, PutOptions};
use puffin::put_registry::Factory;
/// Minimal placeholder registry for the sppuffin prototype.
/// In the real system this would expose PutRegistry and descriptors compatible
/// with the puffin framework. For the prototype a simple unit struct is fine.
use puffin::put_registry::PutRegistry;
use puffin::stream::MemoryStream;

use crate::protocol::{SwissPUTConfig, SwissProtocolBehavior};
use crate::swisspost::control_component::ControlComponentService;
use crate::swisspost::postgres::{
    postgres_is_started, reset_postgres, start_postgres, stop_postgres, SharedPostgres,
};
use crate::swisspost::{visit_covered_probes, JacocoCoverageClient, JmsConfig, JmsProducer};

/// Thread-safe handle shared by the PUT factory and its managed services.
type SharedServices = Arc<Mutex<ManagedServices>>;

/// Keeps one JMS producer alive and serializes access to its session.
struct JmsWorker {
    producer: Mutex<JmsProducer>,
}

impl JmsWorker {
    /// Connects to the configured broker and creates a reusable producer.
    fn connect() -> Result<Self, PuffinError> {
        let producer = JmsProducer::connect(JmsConfig::from_env()).map_err(|error| {
            PuffinError::Put(format!("failed to connect to JMS broker: {error}"))
        })?;

        Ok(Self {
            producer: Mutex::new(producer),
        })
    }

    /// Sends one serialized vote message through this worker's producer.
    fn send_bytes(&self, message: &[u8]) -> Result<(), PuffinError> {
        self.producer
            .lock()
            .map_err(|_| PuffinError::Put("JMS producer lock is poisoned".to_string()))?
            .send_bytes(message)
            .map_err(|error| PuffinError::Put(format!("failed to send JMS message: {error}")))
    }
}

impl Drop for JmsWorker {
    /// Closes the producer when its final worker-owned reference is dropped.
    fn drop(&mut self) {
        self.producer
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .close();
    }
}

/// Shared reference to a worker's reusable JMS connection.
type SharedJmsWorker = Arc<JmsWorker>;

/// Keeps one JaCoCo JMX client alive and serializes coverage queries.
struct JacocoWorker {
    client: Mutex<JacocoCoverageClient>,
}

impl JacocoWorker {
    /// Connects to the configured JaCoCo JMX endpoint.
    fn connect() -> Result<Self, PuffinError> {
        let client = JacocoCoverageClient::from_env().map_err(|error| {
            PuffinError::Put(format!("failed to connect to JaCoCo JMX: {error}"))
        })?;

        Ok(Self {
            client: Mutex::new(client),
        })
    }

    /// Fetches JaCoCo execution data, optionally clearing JaCoCo's probe counters.
    fn get_execution_data(&self, reset: bool) -> Result<Vec<u8>, PuffinError> {
        self.client
            .lock()
            .map_err(|_| PuffinError::Put("JaCoCo client lock is poisoned".to_string()))?
            .get_execution_data(reset)
            .map_err(|error| {
                PuffinError::Put(format!("failed to retrieve JaCoCo execution data: {error}"))
            })
    }
}

impl Drop for JacocoWorker {
    /// Closes the JMX connection when the worker is no longer shared.
    fn drop(&mut self) {
        self.client
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .close();
    }
}

/// Shared reference to a worker's reusable JaCoCo client.
type SharedJacocoWorker = Arc<JacocoWorker>;

/// Coordinates the Control Component and PostgreSQL services used by the PUT.
struct ManagedServices {
    owner_pid: u32,
    control_component: ControlComponentService,
    postgres: SharedPostgres,
}

impl ManagedServices {
    /// Creates the service handles before either external service is started.
    fn new() -> Self {
        Self {
            owner_pid: std::process::id(),
            control_component: ControlComponentService::new(),
            postgres: crate::swisspost::postgres::PostgresService::shared(),
        }
    }

    /// Starts PostgreSQL first, then starts the Control Component.
    fn start(&mut self) -> Result<(), PuffinError> {
        // The Control Component needs PostgreSQL to be available during startup.
        start_postgres(&self.postgres)?;

        self.control_component.start()
    }

    /// Restores PostgreSQL between PUTs while keeping the Control Component running.
    fn restart_for_put(&mut self) -> Result<(), PuffinError> {
        if std::process::id() != self.owner_pid {
            return if self.control_component.has_child_handle() {
                reset_postgres(&self.postgres)
            } else {
                Err(PuffinError::Put(
                    "managed services must be started before the fuzzer launcher forks".to_string(),
                ))
            };
        }

        if !postgres_is_started(&self.postgres)? {
            self.start()
        } else {
            reset_postgres(&self.postgres)?;
            self.control_component.start()
        }
    }
}

impl Drop for ManagedServices {
    /// Stops managed services only in the process that originally started them.
    fn drop(&mut self) {
        if std::process::id() != self.owner_pid {
            return;
        }
        self.control_component.stop();
        if let Err(err) = stop_postgres(&self.postgres) {
            log::warn!("failed to stop PostgreSQL: {err}");
        }
    }
}

/// Starts the shared managed services during factory preparation.
fn start_managed_services(services: &SharedServices) -> Result<(), PuffinError> {
    services
        .lock()
        .map_err(|_| PuffinError::Put("sppuffin managed service lock is poisoned".to_string()))?
        .start()
}

/// Resets managed state before creating a PUT, starting services if necessary.
fn restart_managed_services_for_put(services: &SharedServices) -> Result<(), PuffinError> {
    services
        .lock()
        .map_err(|_| PuffinError::Put("sppuffin managed service lock is poisoned".to_string()))?
        .restart_for_put()
}

/// Builds PUT instances and caches one JMS and JaCoCo connection per worker.
struct SppRustFactory {
    services: SharedServices,
    jms: Mutex<Option<SharedJmsWorker>>,
    jacoco: Mutex<Option<SharedJacocoWorker>>,
}

impl SppRustFactory {
    /// Creates a factory with empty worker-level connection caches.
    fn new() -> Self {
        Self {
            services: Arc::new(Mutex::new(ManagedServices::new())),
            jms: Mutex::new(None),
            jacoco: Mutex::new(None),
        }
    }

    /// Returns this factory's cached JMS connection, connecting it on first use.
    fn jms_worker(&self) -> Result<SharedJmsWorker, PuffinError> {
        let mut cached = self
            .jms
            .lock()
            .map_err(|_| PuffinError::Put("JMS cache lock is poisoned".to_string()))?;

        if cached.is_none() {
            *cached = Some(Arc::new(JmsWorker::connect()?));
        }

        cached
            .as_ref()
            .cloned()
            .ok_or_else(|| PuffinError::Put("JMS producer was not initialized".to_string()))
    }

    /// Returns this factory's cached JaCoCo client, connecting it on first use.
    fn jacoco_worker(&self) -> Result<SharedJacocoWorker, PuffinError> {
        let mut cached = self
            .jacoco
            .lock()
            .map_err(|_| PuffinError::Put("JaCoCo cache lock is poisoned".to_string()))?;

        if cached.is_none() {
            *cached = Some(Arc::new(JacocoWorker::connect()?));
        }

        cached
            .as_ref()
            .cloned()
            .ok_or_else(|| PuffinError::Put("JaCoCo client was not initialized".to_string()))
    }
}

impl Factory<SwissProtocolBehavior> for SppRustFactory {
    /// Starts shared services before the fuzzer begins creating PUTs.
    fn prepare(&self) -> Result<(), PuffinError> {
        start_managed_services(&self.services)
    }

    /// Creates a PUT with shared service and worker-scoped connection handles.
    fn create(
        &self,
        agent_descriptor: &AgentDescriptor<SwissPUTConfig>,
        _claims: &GlobalClaimList<<SwissProtocolBehavior as ProtocolBehavior>::Claim>,
        _options: &PutOptions,
    ) -> Result<Box<dyn Put<SwissProtocolBehavior>>, PuffinError> {
        log::debug!("NEW");
        restart_managed_services_for_put(&self.services)?;
        let postgres = self
            .services
            .lock()
            .map_err(|_| PuffinError::Put("sppuffin managed service lock is poisoned".to_string()))?
            .postgres
            .clone();
        Ok(Box::new(SppPut::new(
            agent_descriptor.clone(),
            postgres,
            self.jms_worker()?,
            self.jacoco_worker()?,
        )))
    }

    /// Names this factory for Puffin's PUT registry.
    fn name(&self) -> String {
        "spp-rust-put".to_string()
    }

    /// Reports the harness version associated with this factory.
    fn versions(&self) -> Vec<(String, String)> {
        vec![("harness".to_string(), "sppuffin-prototype".to_string())]
    }

    /// Reports whether this factory supports a requested optional capability.
    fn supports(&self, _capability: &str) -> bool {
        false
    }

    /// Clones the factory while giving the new worker fresh JMS and JaCoCo clients.
    fn clone_factory(&self) -> Box<dyn Factory<SwissProtocolBehavior>> {
        Box::new(SppRustFactory {
            services: Arc::clone(&self.services),
            jms: Mutex::new(None),
            jacoco: Mutex::new(None),
        })
    }
}

/// Implements the SwissPost PUT by forwarding messages and reporting JaCoCo coverage.
struct SppPut {
    descriptor: AgentDescriptor<SwissPUTConfig>,
    stream: MemoryStream,
    jms: SharedJmsWorker,
    jacoco: SharedJacocoWorker,
    coverage_data: Option<Vec<u8>>,
    postgres: SharedPostgres,
}

impl SppPut {
    /// Creates a PUT using the shared database, JMS, and JaCoCo service handles.
    fn new(
        descriptor: AgentDescriptor<SwissPUTConfig>,
        postgres: SharedPostgres,
        jms: SharedJmsWorker,
        jacoco: SharedJacocoWorker,
    ) -> Self {
        Self {
            descriptor,
            stream: MemoryStream::new(),
            jms,
            jacoco,
            coverage_data: None,
            postgres,
        }
    }
}

use puffin::algebra::ConcreteMessage;
use puffin::stream::Stream;

impl Stream<SwissProtocolBehavior> for SppPut {
    /// Sends the produced message to JMS and retains it in the local memory stream.
    fn add_to_inbound(&mut self, message: &ConcreteMessage) {
        let json_fields = serde_json::from_slice::<Value>(message)
            .ok()
            .and_then(|value| {
                value
                    .as_object()
                    .map(|object| object.keys().cloned().collect::<Vec<_>>())
            });
        log::debug!(
            "Outgoing JMS payload: {} bytes, JSON fields: {:?}",
            message.len(),
            json_fields
        );
        if let Err(error) = self.jms.send_bytes(message) {
            log::error!("Error sending JMS message: {error}");
        }

        <MemoryStream as puffin::stream::Stream<SwissProtocolBehavior>>::add_to_inbound(
            &mut self.stream,
            message,
        );
    }

    /// Leaves the outbound protocol flight empty because this PUT is message-driven.
    fn take_message_from_outbound(
        &mut self,
        _output_flight: &mut Option<
            <SwissProtocolBehavior as puffin::protocol::ProtocolBehavior>::OpaqueProtocolMessageFlight,
        >,
    ) -> Result<(), PuffinError> {
        // <MemoryStream as puffin::stream::Stream<SwissProtocolBehavior>>::take_message_from_outbound(
        //     &mut self.stream,
        //     output_flight,
        // );
        Ok(())
    }
}

impl Put<SwissProtocolBehavior> for SppPut {
    /// Reads and resets JaCoCo coverage, then records covered probes in LibAFL's map.
    fn progress(&mut self) -> Result<(), PuffinError> {
        let data = self.jacoco.get_execution_data(true)?;
        record_jacoco_coverage(&data).map_err(|error| {
            log::error!("Failed to map JaCoCo coverage into the LibAFL map: {error}");
            PuffinError::Put(error)
        })?;
        log::debug!("Retrieved JaCoCo execution data ({} bytes)", data.len());
        self.coverage_data = Some(data);
        Ok(())
    }

    /// Restores the PostgreSQL tables from the configured golden snapshot.
    fn reset(&mut self, _new_name: puffin::agent::AgentName) -> Result<(), PuffinError> {
        reset_postgres(&self.postgres)
    }

    /// Returns this PUT's descriptor and configuration.
    fn descriptor(&self) -> &AgentDescriptor<SwissPUTConfig> {
        &self.descriptor
    }

    /// Provides a short human-readable description of this PUT's state.
    fn describe_state(&self) -> String {
        "sppuffin: idle".to_string()
    }

    /// Indicates whether the PUT reports a successful execution state.
    fn is_state_successful(&self) -> bool {
        true
    }

    /// Saves the most recently collected JaCoCo data when the PUT shuts down.
    fn shutdown(&mut self) -> String {
        if let Some(data) = self.coverage_data.take() {
            let destination =
                env::var("SPP_JACOCO_DESTFILE").unwrap_or_else(|_| "./cov.exec".to_string());
            if let Err(error) = std::fs::write(&destination, data) {
                log::error!("Failed to write JaCoCo execution data to {destination}: {error}");
            }
        }
        "sppuffin: shutdown".to_string()
    }

    /// Returns the implementation version used by this PUT.
    fn version() -> String
    where
        Self: Sized,
    {
        "sppuffin-prototype".to_string()
    }
}

/// Hashes each covered JaCoCo probe into the shared map Puffin uses for feedback.
fn record_jacoco_coverage(data: &[u8]) -> Result<(), String> {
    let map_len = unsafe { libafl_targets::MAX_EDGES_FOUND };
    if map_len == 0 {
        return Err("LibAFL coverage map has no active entries".to_string());
    }

    visit_covered_probes(data, |class_id, probe_index| {
        let slot = jacoco_probe_slot(class_id, probe_index, map_len);
        unsafe {
            libafl_targets::EDGES_MAP[slot] = 1;
        }
    })
}

/// Maps one JaCoCo class/probe pair to a stable slot in LibAFL's coverage map.
fn jacoco_probe_slot(class_id: u64, probe_index: usize, map_len: usize) -> usize {
    let mut hash = class_id.wrapping_add((probe_index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^= hash >> 31;
    (hash as usize) % map_len
}

/// Sets the coverage map's active length before Puffin creates its observer.
fn initialize_jacoco_coverage_map() {
    // Puffin sizes its edge observer from MAX_EDGES_FOUND before fuzzing starts.
    unsafe {
        if libafl_targets::MAX_EDGES_FOUND == 0 {
            libafl_targets::MAX_EDGES_FOUND = libafl_targets::EDGES_MAP_DEFAULT_SIZE;
        }
    }
}

/// Builds the PUT registry with the SwissPost implementation as its default PUT.
pub fn spp_registry() -> PutRegistry<SwissProtocolBehavior> {
    initialize_jacoco_coverage_map();
    let puts: Vec<(String, Box<dyn Factory<SwissProtocolBehavior>>)> =
        vec![("spp-rust-put".to_string(), Box::new(SppRustFactory::new()))];

    let default_descriptor = PutDescriptor::new("spp-rust-put", PutOptions::empty());
    PutRegistry::new(puts, default_descriptor)
}
