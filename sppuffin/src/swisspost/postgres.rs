use std::env;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use postgres::{Client, NoTls};

use puffin::error::Error as PuffinError;

const POSTGRES_LOG: &str = "/tmp/pg.log";

/// Shared handle to the PostgreSQL service used by the control-component PUT.
pub(crate) type SharedPostgres = Arc<Mutex<PostgresService>>;

/// Owns the connection and running state for sppuffin's managed PostgreSQL server.
pub(crate) struct PostgresService {
    started: bool,
    client: Option<Client>,
}

impl PostgresService {
    /// Creates a PostgreSQL service handle that has not started the server yet.
    pub(crate) fn shared() -> SharedPostgres {
        Arc::new(Mutex::new(Self {
            started: false,
            client: None,
        }))
    }

    /// Starts PostgreSQL and connects to the configured database.
    pub(crate) fn start(&mut self) -> Result<(), PuffinError> {
        log::debug!("Starting the PostgreSQL database");

        let pgdata = env::var("PGDATA").map_err(|_| {
            PuffinError::Put("PGDATA is not set; enter the sppuffin nix shell first".to_string())
        })?;
        let pghost = env::var("PGHOST").map_err(|_| {
            PuffinError::Put("PGHOST is not set; enter the sppuffin nix shell first".to_string())
        })?;
        let user = env::var("POSTGRES_USER").unwrap_or_else(|_| "control_component".into());
        let password = env::var("POSTGRES_PASSWORD").unwrap_or_else(|_| "control_component".into());
        let database = env::var("POSTGRES_DB").unwrap_or_else(|_| "it".into());

        let output = Command::new("pg_ctl")
            .args([
                "-D",
                &pgdata,
                "restart",
                "-m",
                "fast",
                "-l",
                POSTGRES_LOG,
                "-o",
                &format!("-k {pghost}"),
            ])
            .output()
            .map_err(|error| PuffinError::Put(format!("failed to run pg_ctl restart: {error}")))?;
        if !output.status.success() {
            return Err(PuffinError::Put(format!(
                "pg_ctl restart failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }

        let connection_string =
            format!("host={pghost} user={user} password={password} dbname={database}");
        let start_timeout = Duration::from_secs(20);
        let start_time = Instant::now();
        let mut last_error = None;

        while start_time.elapsed() < start_timeout {
            match Client::connect(&connection_string, NoTls) {
                Ok(mut client) => match client.query_one("SELECT 1", &[]) {
                    Ok(_) => {
                        log::debug!("PostgreSQL is ready");
                        self.started = true;
                        self.client = Some(client);
                        return Ok(());
                    }
                    Err(error) => last_error = Some(error.to_string()),
                },
                Err(error) => last_error = Some(error.to_string()),
            }
            thread::sleep(Duration::from_millis(5));
        }

        Err(PuffinError::Put(format!(
            "PostgreSQL startup timed out{}",
            last_error
                .map(|error| format!(": {error}"))
                .unwrap_or_default()
        )))
    }

    /// Restores every control-component table from the matching table in the `golden` schema.
    pub(crate) fn reset(&mut self) -> Result<(), PuffinError> {
        let client = self.client.as_mut().ok_or_else(|| {
            PuffinError::Put("cannot reset PostgreSQL before it has started".to_string())
        })?;

        client
            .batch_execute(
                "DO $$
DECLARE
  table_name text;
BEGIN
  -- Disable foreign-key triggers while replacing this consistent snapshot.
  PERFORM set_config('session_replication_role', 'replica', true);
  FOR table_name IN
    SELECT tablename
    FROM pg_tables
    WHERE schemaname = 'control_component_1'
    ORDER BY tablename
  LOOP
    EXECUTE format('DELETE FROM control_component_1.%I', table_name);
    EXECUTE format(
      'INSERT INTO control_component_1.%I SELECT * FROM golden.%I',
      table_name,
      table_name
    );
  END LOOP;
END $$;",
            )
            .map_err(|error| {
                PuffinError::Put(format!("failed to restore PostgreSQL from golden: {error}"))
            })
    }

    /// Stops PostgreSQL if this service started it.
    pub(crate) fn stop(&mut self) -> Result<(), PuffinError> {
        if !self.started {
            return Ok(());
        }

        let pgdata = env::var("PGDATA").map_err(|_| {
            PuffinError::Put("PGDATA is not set; cannot stop PostgreSQL".to_string())
        })?;

        // Close sppuffin's own database connection before asking the server to stop.
        self.client.take();
        let output = Command::new("pg_ctl")
            .args(["-D", &pgdata, "stop", "-m", "fast"])
            .output()
            .map_err(|error| PuffinError::Put(format!("failed to run pg_ctl stop: {error}")))?;

        if output.status.success() {
            self.started = false;
            Ok(())
        } else {
            Err(PuffinError::Put(format!(
                "pg_ctl stop failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )))
        }
    }
}

/// Starts the shared PostgreSQL service, returning a clear error if its lock is unavailable.
pub(crate) fn start_postgres(service: &SharedPostgres) -> Result<(), PuffinError> {
    service
        .lock()
        .map_err(|_| PuffinError::Put("PostgreSQL service lock is poisoned".to_string()))?
        .start()
}

/// Reports whether the shared PostgreSQL service has successfully started.
pub(crate) fn postgres_is_started(service: &SharedPostgres) -> Result<bool, PuffinError> {
    service
        .lock()
        .map(|postgres| postgres.started)
        .map_err(|_| PuffinError::Put("PostgreSQL service lock is poisoned".to_string()))
}

/// Restores the shared PostgreSQL service from its `golden` snapshot.
pub(crate) fn reset_postgres(service: &SharedPostgres) -> Result<(), PuffinError> {
    service
        .lock()
        .map_err(|_| PuffinError::Put("PostgreSQL service lock is poisoned".to_string()))?
        .reset()
}

/// Stops the shared PostgreSQL service, returning a clear error if its lock is unavailable.
pub(crate) fn stop_postgres(service: &SharedPostgres) -> Result<(), PuffinError> {
    service
        .lock()
        .map_err(|_| PuffinError::Put("PostgreSQL service lock is poisoned".to_string()))?
        .stop()
}
