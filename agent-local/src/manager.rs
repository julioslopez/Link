//! Multi-station lifecycle manager implementing Phase 1's [`StationManager`] trait
//! with isolated per-station mTLS connections, independent local L2 interface binding,
//! L3 TCP proxy support, state-event broadcasting, and global Kill Switch.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use plc_bridge_core::traits::{StationManager, TunnelConnector};
use plc_bridge_core::{
    CoreError, IsolatedTlsProvider, JsonlAuditLogger, L2CaptureBackend, StationProfile,
    StationState, StationStateEvent, StationStatus, StationsConfig, DEFAULT_STATE_EVENT_CAPACITY,
};
use plc_bridge_proto::TunnelFrame;
use thiserror::Error;
use tokio::sync::{broadcast, RwLock};
use tokio_util::sync::CancellationToken;

use crate::telemetry::{StationDashboardSnapshot, StationTelemetrySnapshot};
use crate::transport::MtlsWssConnector;
use crate::worker::{spawn_station_worker, StationWorkerHandle, WorkerConfig};

/// Errors produced by [`MultiStationManager`].
#[derive(Debug, Error)]
pub enum ManagerError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error("station '{0}' not found")]
    StationNotFound(String),

    #[error("station '{0}' is disabled in configuration")]
    StationDisabled(String),

    #[error("station '{0}' is not currently running")]
    StationNotRunning(String),

    #[error("failed to enqueue outbound frame for station '{0}'")]
    FrameSendFailed(String),
}

/// Manages multiple independent remote stations concurrently with strict mTLS credential
/// and local L2 network interface isolation.
pub struct MultiStationManager<C = MtlsWssConnector<IsolatedTlsProvider>> {
    config: RwLock<StationsConfig>,
    connector: Arc<C>,
    worker_config: WorkerConfig,
    audit_logger: Option<Arc<JsonlAuditLogger>>,
    l2_backend: Option<Arc<dyn L2CaptureBackend>>,
    state_events: broadcast::Sender<StationStateEvent>,
    global_cancel: RwLock<CancellationToken>,
    workers: RwLock<HashMap<String, StationWorkerHandle>>,
}

impl MultiStationManager<MtlsWssConnector<IsolatedTlsProvider>> {
    /// Creates a manager from a validated [`StationsConfig`] without attaching a live L2 NIC
    /// backend (useful for control-plane/mTLS tests or L3-only operation).
    pub fn from_config(
        config: StationsConfig,
        base_dir: Option<PathBuf>,
        worker_config: WorkerConfig,
    ) -> Self {
        Self::build_from_config(config, base_dir, worker_config, None)
    }

    /// Creates a manager with an attached [`L2CaptureBackend`] (either [`crate::PcapL2Backend`]
    /// for production NICs or [`plc_bridge_core::MockL2Backend`] for unprivileged tests).
    pub fn from_config_with_l2(
        config: StationsConfig,
        base_dir: Option<PathBuf>,
        worker_config: WorkerConfig,
        l2_backend: Arc<dyn L2CaptureBackend>,
    ) -> Self {
        Self::build_from_config(config, base_dir, worker_config, Some(l2_backend))
    }

    fn build_from_config(
        config: StationsConfig,
        base_dir: Option<PathBuf>,
        worker_config: WorkerConfig,
        l2_backend: Option<Arc<dyn L2CaptureBackend>>,
    ) -> Self {
        let provider = match base_dir {
            Some(dir) => IsolatedTlsProvider::with_base_dir(dir),
            None => IsolatedTlsProvider::new(),
        };
        let audit_logger = Some(Arc::new(JsonlAuditLogger::new(
            config.global_settings.audit_log_path.clone(),
        )));
        Self::with_connector_and_l2(
            config,
            Arc::new(MtlsWssConnector::new(provider)),
            worker_config,
            audit_logger,
            l2_backend,
        )
    }
}

impl<C> MultiStationManager<C>
where
    C: TunnelConnector + 'static,
{
    pub fn with_connector(
        config: StationsConfig,
        connector: Arc<C>,
        worker_config: WorkerConfig,
        audit_logger: Option<Arc<JsonlAuditLogger>>,
    ) -> Self {
        Self::with_connector_and_l2(config, connector, worker_config, audit_logger, None)
    }

    pub fn with_connector_and_l2(
        config: StationsConfig,
        connector: Arc<C>,
        worker_config: WorkerConfig,
        audit_logger: Option<Arc<JsonlAuditLogger>>,
        l2_backend: Option<Arc<dyn L2CaptureBackend>>,
    ) -> Self {
        let (state_events, _) = broadcast::channel(DEFAULT_STATE_EVENT_CAPACITY * 4);
        Self {
            config: RwLock::new(config),
            connector,
            worker_config,
            audit_logger,
            l2_backend,
            state_events,
            global_cancel: RwLock::new(CancellationToken::new()),
            workers: RwLock::new(HashMap::new()),
        }
    }

    /// Subscribes to state-change events from all managed stations (ready for Phase 4 UI/IPC).
    pub fn subscribe_state_events(&self) -> broadcast::Receiver<StationStateEvent> {
        self.state_events.subscribe()
    }

    /// Starts all stations configured with `enabled == true && auto_connect == true`.
    pub async fn start_auto_connect_stations(&self) -> Result<(), ManagerError> {
        let ids: Vec<String> = {
            let cfg = self.config.read().await;
            cfg.stations
                .iter()
                .filter(|s| s.enabled && s.auto_connect)
                .map(|s| s.id.clone())
                .collect()
        };

        for id in ids {
            self.connect_station(&id).await?;
        }
        Ok(())
    }

    /// Returns the current runtime state of a specific station.
    pub async fn station_state(&self, station_id: &str) -> Result<StationState, ManagerError> {
        {
            let cfg = self.config.read().await;
            if cfg.find_station(station_id).is_none() {
                return Err(ManagerError::StationNotFound(station_id.to_string()));
            }
        }
        let workers = self.workers.read().await;
        if let Some(worker) = workers.get(station_id) {
            Ok(worker.state().await)
        } else {
            Ok(StationState::Disconnected)
        }
    }

    /// Returns the currently negotiated `SessionID` for a station (`0` if not connected).
    pub async fn station_session_id(&self, station_id: &str) -> Result<u32, ManagerError> {
        let workers = self.workers.read().await;
        let worker = workers
            .get(station_id)
            .ok_or_else(|| ManagerError::StationNotRunning(station_id.to_string()))?;
        Ok(worker.session_id())
    }

    /// Sends a binary tunnel frame over a specific station's active worker.
    pub async fn send_frame(
        &self,
        station_id: &str,
        frame: TunnelFrame,
    ) -> Result<(), ManagerError> {
        let workers = self.workers.read().await;
        let worker = workers
            .get(station_id)
            .ok_or_else(|| ManagerError::StationNotRunning(station_id.to_string()))?;
        worker
            .send_frame(frame)
            .await
            .map_err(|_| ManagerError::FrameSendFailed(station_id.to_string()))
    }

    /// Subscribes to inbound data-plane frames received by a running station worker.
    pub async fn subscribe_inbound(
        &self,
        station_id: &str,
    ) -> Result<broadcast::Receiver<TunnelFrame>, ManagerError> {
        let workers = self.workers.read().await;
        let worker = workers
            .get(station_id)
            .ok_or_else(|| ManagerError::StationNotRunning(station_id.to_string()))?;
        Ok(worker.subscribe_inbound())
    }

    /// Returns a rich per-station dashboard snapshot including live telemetry
    /// (uptime, last heartbeat, L2/L3 counters, session ID, and error reason).
    pub async fn dashboard_snapshots(&self) -> Vec<StationDashboardSnapshot> {
        let profiles = { self.config.read().await.stations.clone() };
        let workers = self.workers.read().await;

        let mut snapshots = Vec::with_capacity(profiles.len());
        for profile in profiles {
            let (state, session_id, telemetry) = match workers.get(&profile.id) {
                Some(worker) => (
                    worker.state().await,
                    worker.session_id(),
                    worker.telemetry(),
                ),
                None => (
                    StationState::Disconnected,
                    0,
                    StationTelemetrySnapshot::default(),
                ),
            };
            snapshots.push(StationDashboardSnapshot {
                id: profile.id,
                name: profile.name,
                group: profile.group,
                enabled: profile.enabled,
                auto_connect: profile.auto_connect,
                remote_url: profile.remote_url,
                nic_name: profile.local_network.nic_name,
                allowed_tcp_ports: profile.local_network.allowed_tcp_ports,
                state,
                session_id,
                telemetry,
            });
        }
        snapshots
    }

    /// Returns a cloned snapshot of the current validated `StationsConfig`.
    pub async fn config_snapshot(&self) -> StationsConfig {
        self.config.read().await.clone()
    }

    /// Replaces the in-memory `StationsConfig` after validating it, disconnecting any
    /// station that was removed or whose profile was modified.
    pub async fn sync_config(&self, updated: StationsConfig) -> Result<(), ManagerError> {
        updated.validate()?;

        let to_stop: Vec<String> = {
            let current = self.config.read().await;
            let workers = self.workers.read().await;
            workers
                .keys()
                .filter(|id| match (current.find_station(id), updated.find_station(id)) {
                    (Some(old), Some(new)) => old != new,
                    _ => true,
                })
                .cloned()
                .collect()
        };

        for id in to_stop {
            let removed = { self.workers.write().await.remove(&id) };
            if let Some(worker) = removed {
                worker.stop_and_wait().await;
            }
        }

        *self.config.write().await = updated;
        Ok(())
    }

    /// Updates an existing station profile (disconnecting it cleanly if currently running).
    pub async fn update_station(
        &self,
        original_id: &str,
        profile: StationProfile,
    ) -> Result<(), ManagerError> {
        profile.validate()?;
        let mut next_cfg = self.config.read().await.clone();
        let idx = next_cfg
            .stations
            .iter()
            .position(|s| s.id == original_id)
            .ok_or_else(|| ManagerError::StationNotFound(original_id.to_string()))?;

        if profile.id != original_id && next_cfg.find_station(&profile.id).is_some() {
            return Err(ManagerError::Core(CoreError::DuplicateStationId(profile.id)));
        }
        next_cfg.stations[idx] = profile;
        self.sync_config(next_cfg).await
    }

    /// Removes a station profile (disconnecting it cleanly first if active).
    pub async fn delete_station(&self, station_id: &str) -> Result<(), ManagerError> {
        let mut next_cfg = self.config.read().await.clone();
        let idx = next_cfg
            .stations
            .iter()
            .position(|s| s.id == station_id)
            .ok_or_else(|| ManagerError::StationNotFound(station_id.to_string()))?;
        next_cfg.stations.remove(idx);
        self.sync_config(next_cfg).await
    }
}

impl<C> StationManager for MultiStationManager<C>
where
    C: TunnelConnector + 'static,
{
    type Error = ManagerError;

    async fn list_stations(&self) -> Result<Vec<StationStatus>, Self::Error> {
        let profiles = { self.config.read().await.stations.clone() };
        let workers = self.workers.read().await;

        let mut statuses = Vec::with_capacity(profiles.len());
        for profile in profiles {
            let state = match workers.get(&profile.id) {
                Some(worker) => worker.state().await,
                None => StationState::Disconnected,
            };
            statuses.push(StationStatus {
                id: profile.id,
                name: profile.name,
                group: profile.group,
                enabled: profile.enabled,
                auto_connect: profile.auto_connect,
                remote_url: profile.remote_url,
                state,
            });
        }
        Ok(statuses)
    }

    async fn connect_station(&self, station_id: &str) -> Result<(), Self::Error> {
        let profile = {
            let cfg = self.config.read().await;
            cfg.find_station(station_id)
                .cloned()
                .ok_or_else(|| ManagerError::StationNotFound(station_id.to_string()))?
        };

        if !profile.enabled {
            return Err(ManagerError::StationDisabled(station_id.to_string()));
        }

        let existing = { self.workers.write().await.remove(station_id) };
        if let Some(prev) = existing {
            prev.stop_and_wait().await;
        }

        let child_token = { self.global_cancel.read().await.child_token() };
        let handle = spawn_station_worker(
            profile,
            Arc::clone(&self.connector),
            self.worker_config.clone(),
            self.state_events.clone(),
            child_token,
            self.audit_logger.clone(),
            self.l2_backend.clone(),
        );

        self.workers
            .write()
            .await
            .insert(station_id.to_string(), handle);
        Ok(())
    }

    async fn disconnect_station(&self, station_id: &str) -> Result<(), Self::Error> {
        {
            let cfg = self.config.read().await;
            if cfg.find_station(station_id).is_none() {
                return Err(ManagerError::StationNotFound(station_id.to_string()));
            }
        }

        let removed = { self.workers.write().await.remove(station_id) };
        if let Some(worker) = removed {
            worker.stop_and_wait().await;
        }
        Ok(())
    }

    async fn disconnect_all(&self) -> Result<(), Self::Error> {
        // Kill Switch (Section 4.3): cancel global token, replace it for future connections,
        // and await teardown + capture buffer flush of every active station worker.
        {
            let mut global = self.global_cancel.write().await;
            global.cancel();
            *global = CancellationToken::new();
        }

        let drained: Vec<StationWorkerHandle> = {
            let mut workers = self.workers.write().await;
            workers.drain().map(|(_, handle)| handle).collect()
        };

        for worker in drained {
            worker.stop_and_wait().await;
        }
        Ok(())
    }

    async fn add_station(&self, profile: StationProfile) -> Result<(), Self::Error> {
        let mut cfg = self.config.write().await;
        cfg.add_station(profile)?;
        Ok(())
    }
}
