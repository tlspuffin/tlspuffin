use std::fs::OpenOptions;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use puffin::error::Error as PuffinError;

const CONTROL_COMPONENT_JAR: &str =
    "/home/binj/Documents/stageM2/e-voting/control-component/target/control-component-1.6.2.0-runnable.jar";
const CONTROL_COMPONENT_STDOUT: &str = "/tmp/sppuffin-control-component.stdout.log";
const CONTROL_COMPONENT_STDERR: &str = "/tmp/sppuffin-control-component.stderr.log";
const CONTROL_COMPONENT_HEALTH_URL: &str = "http://localhost:8080/actuator/health";

/// Owns the child process running the local Control Component used by sppuffin.
pub(crate) struct ControlComponentService {
    child: Option<Child>,
}

impl ControlComponentService {
    /// Creates a handle for a Control Component that has not been started yet.
    pub(crate) fn new() -> Self {
        Self { child: None }
    }

    /// Reports whether this process holds the child-process handle.
    pub(crate) fn has_child_handle(&self) -> bool {
        self.child.is_some()
    }

    /// Starts the Control Component if needed and waits until its health endpoint is up.
    pub(crate) fn start(&mut self) -> Result<(), PuffinError> {
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(None) => return Ok(()),
                Ok(Some(status)) => {
                    self.child.take();
                    return Err(PuffinError::Put(format!(
                        "control component exited unexpectedly ({status})"
                    )));
                }
                Err(error) => {
                    return Err(PuffinError::Put(format!(
                        "failed to inspect control component: {error}"
                    )));
                }
            }
        }

        let stdout = OpenOptions::new()
            .create(true)
            .append(true)
            .open(CONTROL_COMPONENT_STDOUT)
            .map_err(|error| {
                PuffinError::Put(format!(
                    "failed to open {CONTROL_COMPONENT_STDOUT}: {error}"
                ))
            })?;
        let stderr = OpenOptions::new()
            .create(true)
            .append(true)
            .open(CONTROL_COMPONENT_STDERR)
            .map_err(|error| {
                PuffinError::Put(format!(
                    "failed to open {CONTROL_COMPONENT_STDERR}: {error}"
                ))
            })?;

        log::debug!("Starting the Control Component");
        let child = Command::new("java")
            .args([
                "-javaagent:/home/binj/Programmes/jacoco-0.8.14/lib/jacocoagent.jar=output=tcpserver,address=127.0.0.1,port=6300,jmx=true",
                "-Dcom.sun.management.jmxremote",
                "-Dcom.sun.management.jmxremote.host=127.0.0.1",
                "-Dcom.sun.management.jmxremote.port=9010",
                "-Dcom.sun.management.jmxremote.rmi.port=9010",
                "-Dcom.sun.management.jmxremote.authenticate=false",
                "-Dcom.sun.management.jmxremote.ssl=false",
                "-Djava.rmi.server.hostname=127.0.0.1",
                "-jar",
                CONTROL_COMPONENT_JAR,
            ])
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .map_err(|error| {
                PuffinError::Put(format!(
                    "failed to start Control Component with java -jar {CONTROL_COMPONENT_JAR}: {error}"
                ))
            })?;

        self.wait_until_healthy()?;
        self.child = Some(child);
        Ok(())
    }

    /// Stops the managed Control Component process, if one is running.
    pub(crate) fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            match child.try_wait() {
                Ok(Some(_)) => {}
                Ok(None) => {
                    if let Err(error) = child.kill() {
                        log::warn!("failed to stop Control Component: {error}");
                    }
                    let _ = child.wait();
                }
                Err(error) => log::warn!("failed to inspect Control Component: {error}"),
            }
        }
    }

    /// Polls the local health endpoint until the Control Component reports `UP`.
    fn wait_until_healthy(&self) -> Result<(), PuffinError> {
        log::debug!("Waiting for the Control Component health endpoint");

        loop {
            match reqwest::blocking::get(CONTROL_COMPONENT_HEALTH_URL) {
                Ok(response) if response.status().is_success() => {
                    match response.json::<serde_json::Value>() {
                        Ok(body) if body.get("status").is_some_and(|status| status == "UP") => {
                            log::debug!("Control Component health is UP");
                            return Ok(());
                        }
                        Ok(_) => {}
                        Err(error) => log::error!("invalid Control Component health JSON: {error}"),
                    }
                }
                Ok(_) | Err(_) => {}
            }
            thread::sleep(Duration::from_secs(1));
        }
    }
}
