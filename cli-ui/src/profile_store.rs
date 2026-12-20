//! Station profile CRUD manager, pre-save form validation, atomic `stations.json`
//! persistence, and pre-save mTLS credential verification for the Phase 4 UI.

use std::fs;
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use plc_bridge_core::traits::TlsConfigProvider;
use plc_bridge_core::{
    resolve_credential_path, CoreError, EtherTypeHex, IsolatedTlsProvider, LocalNetworkConfig,
    ProxyConfig, StationAuth, StationProfile, StationsConfig, ETHERTYPE_ARP, ETHERTYPE_IPV4,
    ETHERTYPE_LLDP, ETHERTYPE_PROFINET, PORT_S7COMM,
};
use plc_bridge_proto::KEEP_ALIVE_INTERVAL_MS;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Field-level validation error returned before persisting a station profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormFieldError {
    pub field: String,
    pub message: String,
}

impl FormFieldError {
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

/// Errors produced by [`ProfileStore`] CRUD operations.
#[derive(Debug, Error)]
pub enum ProfileStoreError {
    #[error("form validation failed")]
    Validation(Vec<FormFieldError>),

    #[error("station '{0}' not found")]
    NotFound(String),

    #[error("station id '{0}' already exists")]
    DuplicateId(String),

    #[error(transparent)]
    Core(#[from] CoreError),

    #[error("I/O error persisting stations.json: {0}")]
    Io(#[from] std::io::Error),
}

/// Editable UI form model for creating, editing, or duplicating a remote station profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StationFormInput {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub auto_connect: bool,
    pub remote_host: String,
    #[serde(default = "default_wss_port")]
    pub remote_port: u16,
    #[serde(default = "default_tunnel_path")]
    pub remote_path: String,
    pub nic_name: String,
    pub ca_cert_path: String,
    pub client_cert_path: String,
    pub client_key_path: String,
    /// Comma-separated allowed L3 TCP ports (defaults to `"102"` for S7comm / S7comm Plus).
    #[serde(default = "default_tcp_ports_csv")]
    pub allowed_tcp_ports_csv: String,
    /// Comma-separated allowed IPv4 CIDR subnets (e.g. `"192.168.0.0/24"`).
    #[serde(default = "default_subnets_csv")]
    pub allowed_subnets_csv: String,
    #[serde(default = "default_ethertypes")]
    pub allowed_ethertypes: Vec<String>,
    #[serde(default = "default_true")]
    pub use_system_proxy: bool,
    #[serde(default)]
    pub custom_proxy_url: Option<String>,
    /// Heartbeat interval in milliseconds (spec default: 5000ms).
    #[serde(default = "default_heartbeat_ms")]
    pub heartbeat_interval_ms: u64,
    /// Initial reconnect backoff delay in seconds (spec default: 2s).
    #[serde(default = "default_reconnect_initial_secs")]
    pub reconnect_initial_secs: u64,
    /// Maximum reconnect backoff delay in seconds (spec default: 30s).
    #[serde(default = "default_reconnect_max_secs")]
    pub reconnect_max_secs: u64,
    /// Backoff jitter ratio in `[0.0, 1.0]` (default: 0.2).
    #[serde(default = "default_reconnect_jitter")]
    pub reconnect_jitter_ratio: f64,
}

const fn default_true() -> bool {
    true
}
const fn default_wss_port() -> u16 {
    443
}
fn default_tunnel_path() -> String {
    "/tunnel".to_string()
}
fn default_tcp_ports_csv() -> String {
    PORT_S7COMM.to_string()
}
fn default_subnets_csv() -> String {
    "192.168.0.0/24".to_string()
}
fn default_ethertypes() -> Vec<String> {
    vec![
        EtherTypeHex::new(ETHERTYPE_PROFINET).to_string(),
        EtherTypeHex::new(ETHERTYPE_LLDP).to_string(),
        EtherTypeHex::new(ETHERTYPE_ARP).to_string(),
        EtherTypeHex::new(ETHERTYPE_IPV4).to_string(),
    ]
}
const fn default_heartbeat_ms() -> u64 {
    KEEP_ALIVE_INTERVAL_MS
}
const fn default_reconnect_initial_secs() -> u64 {
    2
}
const fn default_reconnect_max_secs() -> u64 {
    30
}
const fn default_reconnect_jitter() -> f64 {
    0.2
}

impl StationFormInput {
    /// Converts a persisted [`StationProfile`] into editable form fields for editing/duplication.
    pub fn from_profile(profile: &StationProfile) -> Self {
        let (remote_host, remote_port, remote_path) = match Url::parse(&profile.remote_url) {
            Ok(parsed) => (
                parsed.host_str().unwrap_or_default().to_string(),
                parsed.port_or_known_default().unwrap_or(443),
                if parsed.path().is_empty() {
                    "/tunnel".to_string()
                } else {
                    parsed.path().to_string()
                },
            ),
            Err(_) => (profile.remote_url.clone(), 443, "/tunnel".to_string()),
        };

        let allowed_tcp_ports_csv = profile
            .local_network
            .allowed_tcp_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");

        let allowed_subnets_csv = profile
            .local_network
            .allowed_subnets
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");

        let allowed_ethertypes = profile
            .local_network
            .allowed_ethertypes
            .iter()
            .map(ToString::to_string)
            .collect();

        Self {
            id: profile.id.clone(),
            name: profile.name.clone(),
            group: profile.group.clone(),
            enabled: profile.enabled,
            auto_connect: profile.auto_connect,
            remote_host,
            remote_port,
            remote_path,
            nic_name: profile.local_network.nic_name.clone(),
            ca_cert_path: profile.auth.ca_cert_path.to_string_lossy().to_string(),
            client_cert_path: profile.auth.client_cert_path.to_string_lossy().to_string(),
            client_key_path: profile.auth.client_key_path.to_string_lossy().to_string(),
            allowed_tcp_ports_csv,
            allowed_subnets_csv,
            allowed_ethertypes,
            use_system_proxy: profile.proxy.use_system_proxy,
            custom_proxy_url: profile.proxy.custom_proxy_url.clone(),
            heartbeat_interval_ms: KEEP_ALIVE_INTERVAL_MS,
            reconnect_initial_secs: 2,
            reconnect_max_secs: 30,
            reconnect_jitter_ratio: 0.2,
        }
    }

    /// Validates every form field and constructs a Phase 1 [`StationProfile`].
    pub fn validate_and_build_profile(&self) -> Result<StationProfile, Vec<FormFieldError>> {
        let mut errors = Vec::new();

        let id = self.id.trim().to_string();
        if id.is_empty() {
            errors.push(FormFieldError::new(
                "id",
                "El identificador de la estación es obligatorio.",
            ));
        } else if !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            errors.push(FormFieldError::new(
                "id",
                "El identificador solo puede contener letras ASCII, números, '-', '_' y '.'.",
            ));
        }

        let name = self.name.trim().to_string();
        if name.is_empty() {
            errors.push(FormFieldError::new(
                "name",
                "El nombre visible del perfil es obligatorio.",
            ));
        }

        let host = self.remote_host.trim();
        if host.is_empty() {
            errors.push(FormFieldError::new(
                "remote_host",
                "El host o IP del servidor remoto es obligatorio.",
            ));
        } else if host.contains("://") || host.contains('/') || host.contains(' ') {
            errors.push(FormFieldError::new(
                "remote_host",
                "Introduce solo el host o IP (sin esquema 'wss://' ni ruta).",
            ));
        }

        if self.remote_port == 0 {
            errors.push(FormFieldError::new(
                "remote_port",
                "El puerto remoto debe estar entre 1 y 65535.",
            ));
        }

        let clean_path = {
            let trimmed = self.remote_path.trim();
            if trimmed.is_empty() {
                "/tunnel".to_string()
            } else if trimmed.starts_with('/') {
                trimmed.to_string()
            } else {
                format!("/{trimmed}")
            }
        };

        let remote_url = if host.contains(':') && !host.starts_with('[') {
            format!("wss://[{host}]:{}{clean_path}", self.remote_port)
        } else {
            format!("wss://{host}:{}{clean_path}", self.remote_port)
        };
        if !host.is_empty() && self.remote_port > 0 && Url::parse(&remote_url).is_err() {
            errors.push(FormFieldError::new(
                "remote_host",
                "No se pudo construir una URL wss:// válida con este host y puerto.",
            ));
        }

        let nic_name = self.nic_name.trim().to_string();
        if nic_name.is_empty() {
            errors.push(FormFieldError::new(
                "nic_name",
                "Debes seleccionar o indicar un adaptador de red local.",
            ));
        }

        let ca_cert = self.ca_cert_path.trim();
        if ca_cert.is_empty() {
            errors.push(FormFieldError::new(
                "ca_cert_path",
                "La ruta del certificado CA de confianza es obligatoria (mTLS).",
            ));
        }
        let client_cert = self.client_cert_path.trim();
        if client_cert.is_empty() {
            errors.push(FormFieldError::new(
                "client_cert_path",
                "La ruta del certificado de cliente es obligatoria (mTLS).",
            ));
        }
        let client_key = self.client_key_path.trim();
        if client_key.is_empty() {
            errors.push(FormFieldError::new(
                "client_key_path",
                "La ruta de la clave privada de cliente es obligatoria (mTLS).",
            ));
        }

        // Parse allowed L3 TCP ports
        let mut allowed_tcp_ports = Vec::new();
        for token in self
            .allowed_tcp_ports_csv
            .split([',', ';', ' '])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match token.parse::<u16>() {
                Ok(0) => errors.push(FormFieldError::new(
                    "allowed_tcp_ports_csv",
                    "El puerto TCP 0 no es válido.",
                )),
                Ok(p) => {
                    if !allowed_tcp_ports.contains(&p) {
                        allowed_tcp_ports.push(p);
                    }
                }
                Err(_) => errors.push(FormFieldError::new(
                    "allowed_tcp_ports_csv",
                    format!("Puerto TCP inválido: '{token}' (debe estar entre 1 y 65535)."),
                )),
            }
        }
        if allowed_tcp_ports.is_empty() {
            errors.push(FormFieldError::new(
                "allowed_tcp_ports_csv",
                "Configura al menos un puerto L3 permitido (ej. 102 para S7comm).",
            ));
        }

        // Parse allowed CIDR subnets
        let mut allowed_subnets = Vec::new();
        for token in self
            .allowed_subnets_csv
            .split([',', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match token.parse::<IpNet>() {
                Ok(net) => allowed_subnets.push(net),
                Err(_) => errors.push(FormFieldError::new(
                    "allowed_subnets_csv",
                    format!("Subred CIDR inválida: '{token}' (ejemplo: 192.168.0.0/24)."),
                )),
            }
        }

        // Parse EtherTypes
        let raw_ethertypes = if self.allowed_ethertypes.is_empty() {
            default_ethertypes()
        } else {
            self.allowed_ethertypes.clone()
        };
        let mut allowed_ethertypes = Vec::new();
        for et in raw_ethertypes {
            match et.parse::<EtherTypeHex>() {
                Ok(parsed) => allowed_ethertypes.push(parsed),
                Err(_) => errors.push(FormFieldError::new(
                    "allowed_ethertypes",
                    format!("EtherType hexadecimal inválido: '{et}'."),
                )),
            }
        }

        // Validate heartbeat & reconnect policy parameters
        if !(1_000..=60_000).contains(&self.heartbeat_interval_ms) {
            errors.push(FormFieldError::new(
                "heartbeat_interval_ms",
                "El intervalo de heartbeat debe estar entre 1000 ms y 60000 ms.",
            ));
        }
        if self.reconnect_initial_secs == 0 || self.reconnect_initial_secs > 300 {
            errors.push(FormFieldError::new(
                "reconnect_initial_secs",
                "El backoff inicial debe estar entre 1 y 300 segundos.",
            ));
        }
        if self.reconnect_max_secs < self.reconnect_initial_secs || self.reconnect_max_secs > 600 {
            errors.push(FormFieldError::new(
                "reconnect_max_secs",
                "El backoff máximo debe ser >= al inicial y <= 600 segundos.",
            ));
        }
        if !(0.0..=1.0).contains(&self.reconnect_jitter_ratio)
            || self.reconnect_jitter_ratio.is_nan()
        {
            errors.push(FormFieldError::new(
                "reconnect_jitter_ratio",
                "El factor de jitter debe estar entre 0.0 y 1.0.",
            ));
        }

        let custom_proxy_url = self
            .custom_proxy_url
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let proxy = ProxyConfig {
            use_system_proxy: self.use_system_proxy,
            custom_proxy_url,
        };
        if let Err(err) = proxy.validate() {
            errors.push(FormFieldError::new("custom_proxy_url", err.to_string()));
        }

        if !errors.is_empty() {
            return Err(errors);
        }

        let group = self
            .group
            .as_ref()
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty());

        let profile = StationProfile {
            id,
            name,
            group,
            enabled: self.enabled,
            auto_connect: self.auto_connect,
            remote_url,
            auth: StationAuth {
                client_cert_path: PathBuf::from(client_cert),
                client_key_path: PathBuf::from(client_key),
                ca_cert_path: PathBuf::from(ca_cert),
            },
            local_network: LocalNetworkConfig {
                nic_name,
                allowed_ethertypes,
                allowed_tcp_ports,
                allowed_subnets,
            },
            proxy,
        };

        if let Err(err) = profile.validate() {
            return Err(vec![FormFieldError::new("profile", err.to_string())]);
        }

        Ok(profile)
    }
}

/// Request payload for pre-save mTLS certificate verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsVerifyRequest {
    pub ca_cert_path: String,
    pub client_cert_path: String,
    pub client_key_path: String,
}

/// Structured outcome of pre-save mTLS certificate verification (never returns private key bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsVerifyResult {
    pub valid: bool,
    pub message: String,
    pub resolved_ca_path: Option<String>,
    pub resolved_client_cert_path: Option<String>,
    pub resolved_client_key_path: Option<String>,
}

/// Verifies isolated mTLS credentials (paths, X.509 validity window, and key/cert match)
/// prior to saving a station profile.
pub fn verify_tls_credentials(req: &TlsVerifyRequest, base_dir: Option<&Path>) -> TlsVerifyResult {
    let auth = StationAuth {
        ca_cert_path: PathBuf::from(req.ca_cert_path.trim()),
        client_cert_path: PathBuf::from(req.client_cert_path.trim()),
        client_key_path: PathBuf::from(req.client_key_path.trim()),
    };

    if let Err(err) = auth.validate("precheck") {
        return TlsVerifyResult {
            valid: false,
            message: err.to_string(),
            resolved_ca_path: None,
            resolved_client_cert_path: None,
            resolved_client_key_path: None,
        };
    }

    let resolved_ca = resolve_credential_path(&auth.ca_cert_path, base_dir)
        .ok()
        .map(|p| p.display().to_string());
    let resolved_cert = resolve_credential_path(&auth.client_cert_path, base_dir)
        .ok()
        .map(|p| p.display().to_string());
    let resolved_key = resolve_credential_path(&auth.client_key_path, base_dir)
        .ok()
        .map(|p| p.display().to_string());

    let provider = match base_dir {
        Some(dir) => IsolatedTlsProvider::with_base_dir(dir),
        None => IsolatedTlsProvider::new(),
    };

    match provider.build_station_client_config(&auth) {
        Ok(_) => TlsVerifyResult {
            valid: true,
            message: "Certificados mTLS válidos: CA cargada, certificado vigente y clave privada coincidente.".into(),
            resolved_ca_path: resolved_ca,
            resolved_client_cert_path: resolved_cert,
            resolved_client_key_path: resolved_key,
        },
        Err(err) => TlsVerifyResult {
            valid: false,
            message: err.to_string(),
            resolved_ca_path: resolved_ca,
            resolved_client_cert_path: resolved_cert,
            resolved_client_key_path: resolved_key,
        },
    }
}

/// Persistent CRUD store backed by the Phase 1 validated `stations.json` file.
#[derive(Debug)]
pub struct ProfileStore {
    path: PathBuf,
    config: StationsConfig,
}

impl ProfileStore {
    /// Loads and validates `stations.json` from `path`.
    pub fn load(path: impl Into<PathBuf>) -> Result<Self, ProfileStoreError> {
        let path = path.into();
        let config = StationsConfig::load_from_file(&path)?;
        Ok(Self { path, config })
    }

    /// Creates a store wrapping an in-memory `StationsConfig` bound to `path`.
    pub fn from_config(path: impl Into<PathBuf>, config: StationsConfig) -> Result<Self, ProfileStoreError> {
        config.validate()?;
        Ok(Self {
            path: path.into(),
            config,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn base_dir(&self) -> Option<&Path> {
        self.path.parent().filter(|p| !p.as_os_str().is_empty())
    }

    pub fn config(&self) -> &StationsConfig {
        &self.config
    }

    pub fn list(&self) -> &[StationProfile] {
        &self.config.stations
    }

    pub fn get(&self, station_id: &str) -> Option<&StationProfile> {
        self.config.find_station(station_id)
    }

    /// Validates, inserts, and atomically persists a new station profile.
    pub fn create(&mut self, input: &StationFormInput) -> Result<StationProfile, ProfileStoreError> {
        let profile = input
            .validate_and_build_profile()
            .map_err(ProfileStoreError::Validation)?;
        if self.config.find_station(&profile.id).is_some() {
            return Err(ProfileStoreError::DuplicateId(profile.id));
        }

        self.config.stations.push(profile.clone());
        self.persist_atomic()?;
        Ok(profile)
    }

    /// Validates, updates an existing profile (supporting ID renames), and atomically persists.
    pub fn update(
        &mut self,
        original_id: &str,
        input: &StationFormInput,
    ) -> Result<StationProfile, ProfileStoreError> {
        let profile = input
            .validate_and_build_profile()
            .map_err(ProfileStoreError::Validation)?;

        let idx = self
            .config
            .stations
            .iter()
            .position(|s| s.id == original_id)
            .ok_or_else(|| ProfileStoreError::NotFound(original_id.to_string()))?;

        if profile.id != original_id && self.config.find_station(&profile.id).is_some() {
            return Err(ProfileStoreError::DuplicateId(profile.id));
        }

        self.config.stations[idx] = profile.clone();
        self.persist_atomic()?;
        Ok(profile)
    }

    /// Duplicates an existing station profile with a fresh unique ID and `(Copia)` name,
    /// defaulting `auto_connect = false` to avoid accidental dual connections.
    pub fn duplicate(&mut self, source_id: &str) -> Result<StationProfile, ProfileStoreError> {
        let source = self
            .config
            .find_station(source_id)
            .cloned()
            .ok_or_else(|| ProfileStoreError::NotFound(source_id.to_string()))?;

        let mut suffix = 2u32;
        let new_id = loop {
            let candidate = if suffix == 2 {
                format!("{}-copy", source.id)
            } else {
                format!("{}-copy-{suffix}", source.id)
            };
            if self.config.find_station(&candidate).is_none() {
                break candidate;
            }
            suffix += 1;
        };

        let mut duplicated = source;
        duplicated.id = new_id;
        duplicated.name = format!("{} (Copia)", duplicated.name);
        duplicated.auto_connect = false;

        self.config.stations.push(duplicated.clone());
        self.persist_atomic()?;
        Ok(duplicated)
    }

    /// Deletes a station profile by ID and atomically persists the updated `stations.json`.
    pub fn delete(&mut self, station_id: &str) -> Result<StationProfile, ProfileStoreError> {
        let idx = self
            .config
            .stations
            .iter()
            .position(|s| s.id == station_id)
            .ok_or_else(|| ProfileStoreError::NotFound(station_id.to_string()))?;

        let removed = self.config.stations.remove(idx);
        self.persist_atomic()?;
        Ok(removed)
    }

    /// Persists `stations.json` atomically via sibling temp file + rename.
    fn persist_atomic(&self) -> Result<(), ProfileStoreError> {
        let json = self.config.to_json_string_pretty()?;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp_path = self.path.with_extension("json.tmp");
        fs::write(&tmp_path, json)?;
        fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }
}
