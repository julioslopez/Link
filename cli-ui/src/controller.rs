//! Decoupled async UI controller bridging the graphical frontend to `MultiStationManager`,
//! `ProfileStore` (CRUD JSON persistence), `L2CaptureBackend` (`list_interfaces`),
//! and `UiLogStore` via async channels/events without blocking the UI thread.

use std::path::PathBuf;
use std::sync::Arc;

use agent_local::{MultiStationManager, StationDashboardSnapshot, WorkerConfig};
use plc_bridge_core::traits::{StationManager, TunnelConnector};
use plc_bridge_core::{
    IsolatedTlsProvider, L2CaptureBackend, StationState, StationStateEvent, StationsConfig,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, RwLock};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::diagnostics::{
    inspect_l2_diagnostics, L2PrivilegeDiagnostic, UiLogEntry, UiLogLevel, UiLogStore,
    UiNetworkInterface,
};
use crate::profile_store::{
    verify_tls_credentials, ProfileStore, ProfileStoreError, StationFormInput, TlsVerifyRequest,
    TlsVerifyResult,
};

/// Real-time push event streamed to UI subscribers (SSE) whenever station state or logs change.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiStreamEvent {
    StateChanged { event: StationStateEvent },
    Log { entry: UiLogEntry },
    ProfilesUpdated,
}

/// Complete dashboard payload returned to the graphical UI on initial load or refresh.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardStatePayload {
    pub config_path: String,
    pub stations: Vec<StationDashboardSnapshot>,
    pub profiles: Vec<StationFormInput>,
    pub interfaces: Vec<UiNetworkInterface>,
    pub diagnostics: L2PrivilegeDiagnostic,
}

/// Reactive controller decoupling visual UI components from networking, capture, and persistence.
pub struct UiController<C = agent_local::MtlsWssConnector<IsolatedTlsProvider>>
where
    C: TunnelConnector + 'static,
{
    store: RwLock<ProfileStore>,
    manager: Arc<MultiStationManager<C>>,
    l2_backend: Arc<dyn L2CaptureBackend>,
    logs: Arc<UiLogStore>,
    ui_events: broadcast::Sender<UiStreamEvent>,
    shutdown: CancellationToken,
    event_pump: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl UiController<agent_local::MtlsWssConnector<IsolatedTlsProvider>> {
    /// Builds a production or mock-L2 controller backed by `stations.json` at `config_path`.
    pub fn from_file(
        config_path: impl Into<PathBuf>,
        worker_config: WorkerConfig,
        l2_backend: Arc<dyn L2CaptureBackend>,
        attach_l2_to_manager: bool,
    ) -> Result<Arc<Self>, ProfileStoreError> {
        let path = config_path.into();
        let store = ProfileStore::load(&path)?;
        let base_dir = store.base_dir().map(PathBuf::from);
        let cfg = store.config().clone();

        let manager = if attach_l2_to_manager {
            Arc::new(MultiStationManager::from_config_with_l2(
                cfg,
                base_dir,
                worker_config,
                Arc::clone(&l2_backend),
            ))
        } else {
            Arc::new(MultiStationManager::from_config(
                cfg,
                base_dir,
                worker_config,
            ))
        };

        Ok(Self::new(store, manager, l2_backend))
    }

    /// Builds a controller from an in-memory `StationsConfig` bound to `config_path`.
    pub fn from_config(
        config_path: impl Into<PathBuf>,
        config: StationsConfig,
        worker_config: WorkerConfig,
        l2_backend: Arc<dyn L2CaptureBackend>,
        attach_l2_to_manager: bool,
    ) -> Result<Arc<Self>, ProfileStoreError> {
        let path = config_path.into();
        let store = ProfileStore::from_config(&path, config.clone())?;
        let base_dir = store.base_dir().map(PathBuf::from);

        let manager = if attach_l2_to_manager {
            Arc::new(MultiStationManager::from_config_with_l2(
                config,
                base_dir,
                worker_config,
                Arc::clone(&l2_backend),
            ))
        } else {
            Arc::new(MultiStationManager::from_config(
                config,
                base_dir,
                worker_config,
            ))
        };

        Ok(Self::new(store, manager, l2_backend))
    }
}

impl<C> UiController<C>
where
    C: TunnelConnector + 'static,
{
    /// Wires the controller to an existing [`ProfileStore`], [`MultiStationManager`], and
    /// [`L2CaptureBackend`], spawning a background reactive task subscribing to Phase 2 state events.
    pub fn new(
        store: ProfileStore,
        manager: Arc<MultiStationManager<C>>,
        l2_backend: Arc<dyn L2CaptureBackend>,
    ) -> Arc<Self> {
        let logs = Arc::new(UiLogStore::new());
        let (ui_events, _) = broadcast::channel(512);
        let shutdown = CancellationToken::new();

        // Log initial OS L2 privilege diagnostic so it is immediately visible in logs & banner.
        let (diag, _) = inspect_l2_diagnostics(l2_backend.as_ref());
        if diag.has_l2_capture_privilege {
            logs.push(UiLogLevel::Info, None, &diag.summary);
        } else {
            logs.push(UiLogLevel::Warn, None, &diag.summary);
        }

        // Subscribe reactively to Phase 2 StationStateMachine broadcast events.
        let mut state_rx = manager.subscribe_state_events();
        let pump_logs = Arc::clone(&logs);
        let pump_events = ui_events.clone();
        let pump_shutdown = shutdown.clone();

        let pump_task = tokio::spawn(async move {
            loop {
                let ev = tokio::select! {
                    _ = pump_shutdown.cancelled() => break,
                    res = state_rx.recv() => match res {
                        Ok(ev) => ev,
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                };

                let (level, msg) = match &ev.to {
                    StationState::Error(reason) => (
                        UiLogLevel::Error,
                        format!("Estado {:?} -> ERROR: {}", ev.from, reason),
                    ),
                    StationState::ConnectedIdle => (
                        UiLogLevel::Info,
                        format!("Túnel mTLS autenticado ({:?} -> CONNECTED_IDLE)", ev.from),
                    ),
                    StationState::TrafficActive => (
                        UiLogLevel::Info,
                        "Tráfico L2/L3 activo en el túnel (TRAFFIC_ACTIVE)".to_string(),
                    ),
                    StationState::Connecting => (
                        UiLogLevel::Info,
                        format!("Conectando túnel TLS 1.3 mTLS ({:?} -> CONNECTING)", ev.from),
                    ),
                    StationState::Disconnected => (
                        UiLogLevel::Info,
                        format!("Estación desconectada ({:?} -> DISCONNECTED)", ev.from),
                    ),
                };

                let log_entry = pump_logs.push(level, Some(ev.station_id.clone()), msg);
                let _ = pump_events.send(UiStreamEvent::Log { entry: log_entry });
                let _ = pump_events.send(UiStreamEvent::StateChanged { event: ev });
            }
        });

        Arc::new(Self {
            store: RwLock::new(store),
            manager,
            l2_backend,
            logs,
            ui_events,
            shutdown,
            event_pump: tokio::sync::Mutex::new(Some(pump_task)),
        })
    }

    pub fn manager(&self) -> Arc<MultiStationManager<C>> {
        Arc::clone(&self.manager)
    }

    pub fn logs(&self) -> Arc<UiLogStore> {
        Arc::clone(&self.logs)
    }

    pub fn subscribe_ui_events(&self) -> broadcast::Receiver<UiStreamEvent> {
        self.ui_events.subscribe()
    }

    /// Returns a complete, non-blocking snapshot of stations, editable forms, interfaces,
    /// and OS L2 privilege diagnostics.
    pub async fn dashboard_state(&self) -> DashboardStatePayload {
        let (config_path, profiles) = {
            let store = self.store.read().await;
            let forms = store
                .list()
                .iter()
                .map(StationFormInput::from_profile)
                .collect();
            (store.path().display().to_string(), forms)
        };
        let stations = self.manager.dashboard_snapshots().await;
        let (diagnostics, interfaces) = inspect_l2_diagnostics(self.l2_backend.as_ref());

        DashboardStatePayload {
            config_path,
            stations,
            profiles,
            interfaces,
            diagnostics,
        }
    }

    /// Refreshes local network adapters via Phase 3's `list_interfaces()`.
    pub fn refresh_interfaces(&self) -> (L2PrivilegeDiagnostic, Vec<UiNetworkInterface>) {
        inspect_l2_diagnostics(self.l2_backend.as_ref())
    }

    /// Pre-verifies mTLS credentials (CA, client cert, private key) prior to saving.
    pub async fn verify_tls(&self, req: &TlsVerifyRequest) -> TlsVerifyResult {
        let base_dir = { self.store.read().await.base_dir().map(PathBuf::from) };
        verify_tls_credentials(req, base_dir.as_deref())
    }

    pub async fn create_profile(
        &self,
        input: &StationFormInput,
    ) -> Result<StationFormInput, ProfileStoreError> {
        let (profile, updated_cfg) = {
            let mut store = self.store.write().await;
            let created = store.create(input)?;
            (created, store.config().clone())
        };

        let _ = self.manager.sync_config(updated_cfg).await;
        let entry = self.logs.push(
            UiLogLevel::Info,
            Some(profile.id.clone()),
            format!("Perfil '{}' creado y guardado en stations.json", profile.name),
        );
        let _ = self.ui_events.send(UiStreamEvent::Log { entry });
        let _ = self.ui_events.send(UiStreamEvent::ProfilesUpdated);
        Ok(StationFormInput::from_profile(&profile))
    }

    pub async fn update_profile(
        &self,
        original_id: &str,
        input: &StationFormInput,
    ) -> Result<StationFormInput, ProfileStoreError> {
        let (profile, updated_cfg) = {
            let mut store = self.store.write().await;
            let updated = store.update(original_id, input)?;
            (updated, store.config().clone())
        };

        let _ = self.manager.sync_config(updated_cfg).await;
        let entry = self.logs.push(
            UiLogLevel::Info,
            Some(profile.id.clone()),
            format!("Perfil '{}' actualizado y persistido", profile.name),
        );
        let _ = self.ui_events.send(UiStreamEvent::Log { entry });
        let _ = self.ui_events.send(UiStreamEvent::ProfilesUpdated);
        Ok(StationFormInput::from_profile(&profile))
    }

    pub async fn duplicate_profile(
        &self,
        source_id: &str,
    ) -> Result<StationFormInput, ProfileStoreError> {
        let (profile, updated_cfg) = {
            let mut store = self.store.write().await;
            let dup = store.duplicate(source_id)?;
            (dup, store.config().clone())
        };

        let _ = self.manager.sync_config(updated_cfg).await;
        let entry = self.logs.push(
            UiLogLevel::Info,
            Some(profile.id.clone()),
            format!("Perfil duplicado desde '{}' como '{}'", source_id, profile.id),
        );
        let _ = self.ui_events.send(UiStreamEvent::Log { entry });
        let _ = self.ui_events.send(UiStreamEvent::ProfilesUpdated);
        Ok(StationFormInput::from_profile(&profile))
    }

    pub async fn delete_profile(&self, station_id: &str) -> Result<(), ProfileStoreError> {
        let updated_cfg = {
            let mut store = self.store.write().await;
            let _ = store.delete(station_id)?;
            store.config().clone()
        };

        let _ = self.manager.sync_config(updated_cfg).await;
        let entry = self.logs.push(
            UiLogLevel::Warn,
            Some(station_id.to_string()),
            format!("Perfil '{}' eliminado de stations.json", station_id),
        );
        let _ = self.ui_events.send(UiStreamEvent::Log { entry });
        let _ = self.ui_events.send(UiStreamEvent::ProfilesUpdated);
        Ok(())
    }

    pub async fn connect_station(&self, station_id: &str) -> Result<(), String> {
        self.manager
            .connect_station(station_id)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn disconnect_station(&self, station_id: &str) -> Result<(), String> {
        self.manager
            .disconnect_station(station_id)
            .await
            .map_err(|e| e.to_string())
    }

    /// Kill Switch: disconnects all active station tunnels immediately and flushes L2 buffers.
    pub async fn disconnect_all(&self) -> Result<(), String> {
        let entry = self.logs.push(
            UiLogLevel::Warn,
            None,
            "Kill Switch ejecutado: desconectando todas las estaciones activas y vaciando buffers L2",
        );
        let _ = self.ui_events.send(UiStreamEvent::Log { entry });
        self.manager
            .disconnect_all()
            .await
            .map_err(|e| e.to_string())
    }

    /// Cleanly disconnects all active tunnels and stops the background event pump before app exit.
    pub async fn shutdown(&self) {
        let _ = self.manager.disconnect_all().await;
        self.shutdown.cancel();
        if let Some(handle) = self.event_pump.lock().await.take() {
            let _ = handle.await;
        }
    }
}
