use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use ipnet::IpNet;
use plc_bridge_proto::StationMetadata;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;

use crate::CoreError;

/// Supported `stations.json` schema version.
pub const STATIONS_CONFIG_VERSION: &str = "1.0";

/// Logging verbosity level configured in `global_settings.log_level`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl Default for LogLevel {
    fn default() -> Self {
        Self::Info
    }
}

/// Strongly-typed Ethernet II EtherType serialized as a 4-digit hex string (e.g. `"0x8892"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EtherTypeHex(pub u16);

impl EtherTypeHex {
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    pub const fn as_u16(self) -> u16 {
        self.0
    }
}

impl fmt::Display for EtherTypeHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:04X}", self.0)
    }
}

impl FromStr for EtherTypeHex {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let hex_digits = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .ok_or_else(|| CoreError::InvalidEtherType(s.to_string()))?;

        if hex_digits.is_empty() || hex_digits.len() > 4 {
            return Err(CoreError::InvalidEtherType(s.to_string()));
        }

        let value = u16::from_str_radix(hex_digits, 16)
            .map_err(|_| CoreError::InvalidEtherType(s.to_string()))?;
        Ok(Self(value))
    }
}

impl Serialize for EtherTypeHex {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for EtherTypeHex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        raw.parse::<Self>().map_err(serde::de::Error::custom)
    }
}

/// Global settings shared across all configured stations (`global_settings`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalSettings {
    pub ipc_socket: String,
    #[serde(default)]
    pub log_level: LogLevel,
    pub audit_log_path: PathBuf,
}

impl GlobalSettings {
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.ipc_socket.trim().is_empty() {
            return Err(CoreError::Validation(
                "global_settings.ipc_socket must not be empty".into(),
            ));
        }
        if self.audit_log_path.as_os_str().is_empty() {
            return Err(CoreError::Validation(
                "global_settings.audit_log_path must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Mandatory per-station mTLS certificate material (`auth`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StationAuth {
    pub client_cert_path: PathBuf,
    pub client_key_path: PathBuf,
    pub ca_cert_path: PathBuf,
}

impl StationAuth {
    pub fn validate(&self, station_id: &str) -> Result<(), CoreError> {
        if self.client_cert_path.as_os_str().is_empty() {
            return Err(CoreError::Validation(format!(
                "station '{station_id}': auth.client_cert_path is required for mTLS"
            )));
        }
        if self.client_key_path.as_os_str().is_empty() {
            return Err(CoreError::Validation(format!(
                "station '{station_id}': auth.client_key_path is required for mTLS"
            )));
        }
        if self.ca_cert_path.as_os_str().is_empty() {
            return Err(CoreError::Validation(format!(
                "station '{station_id}': auth.ca_cert_path is required for mTLS"
            )));
        }
        Ok(())
    }
}

/// Local physical NIC capture and traffic allowlist policy (`local_network`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalNetworkConfig {
    pub nic_name: String,
    pub allowed_ethertypes: Vec<EtherTypeHex>,
    pub allowed_tcp_ports: Vec<u16>,
    pub allowed_subnets: Vec<IpNet>,
}

impl LocalNetworkConfig {
    pub fn validate(&self, station_id: &str) -> Result<(), CoreError> {
        if self.nic_name.trim().is_empty() {
            return Err(CoreError::Validation(format!(
                "station '{station_id}': local_network.nic_name must not be empty"
            )));
        }
        if self.allowed_ethertypes.is_empty() {
            return Err(CoreError::Validation(format!(
                "station '{station_id}': local_network.allowed_ethertypes must contain at least one EtherType"
            )));
        }
        if self.allowed_tcp_ports.contains(&0) {
            return Err(CoreError::Validation(format!(
                "station '{station_id}': local_network.allowed_tcp_ports cannot include port 0"
            )));
        }
        Ok(())
    }
}

/// Optional HTTP/SOCKS proxy settings for reaching the cloud VM (`proxy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    #[serde(default = "default_true")]
    pub use_system_proxy: bool,
    #[serde(default)]
    pub custom_proxy_url: Option<String>,
}

const fn default_true() -> bool {
    true
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            use_system_proxy: true,
            custom_proxy_url: None,
        }
    }
}

impl ProxyConfig {
    pub fn validate(&self) -> Result<(), CoreError> {
        if let Some(ref raw_url) = self.custom_proxy_url {
            let parsed = Url::parse(raw_url).map_err(|e| CoreError::InvalidProxyUrl {
                url: raw_url.clone(),
                reason: e.to_string(),
            })?;
            match parsed.scheme() {
                "http" | "https" | "socks5" | "socks5h" => {}
                scheme => {
                    return Err(CoreError::InvalidProxyUrl {
                        url: raw_url.clone(),
                        reason: format!("unsupported proxy scheme '{scheme}'"),
                    });
                }
            }
            if parsed.host_str().is_none() {
                return Err(CoreError::InvalidProxyUrl {
                    url: raw_url.clone(),
                    reason: "proxy URL must include a host".into(),
                });
            }
        }
        Ok(())
    }
}

/// Configuration profile for a single remote engineering VM station.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StationProfile {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub auto_connect: bool,
    pub remote_url: String,
    pub auth: StationAuth,
    pub local_network: LocalNetworkConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
}

impl StationProfile {
    /// Validates all profile invariants required by Sections 1.1, 2.1, and 4.3.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.id.trim().is_empty() {
            return Err(CoreError::Validation(
                "station id must not be empty".into(),
            ));
        }
        if !self
            .id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(CoreError::Validation(format!(
                "station id '{}' contains unsupported characters",
                self.id
            )));
        }
        if self.name.trim().is_empty() {
            return Err(CoreError::Validation(format!(
                "station '{}': name must not be empty",
                self.id
            )));
        }

        let parsed_url = Url::parse(&self.remote_url).map_err(|e| CoreError::InvalidRemoteUrl {
            url: self.remote_url.clone(),
            reason: e.to_string(),
        })?;
        if parsed_url.scheme() != "wss" {
            return Err(CoreError::InvalidRemoteUrl {
                url: self.remote_url.clone(),
                reason: format!(
                    "expected 'wss' scheme for TLS 1.3 WebSocket tunnel, got '{}'",
                    parsed_url.scheme()
                ),
            });
        }
        if parsed_url.host_str().is_none() {
            return Err(CoreError::InvalidRemoteUrl {
                url: self.remote_url.clone(),
                reason: "remote_url must include a host".into(),
            });
        }

        self.auth.validate(&self.id)?;
        self.local_network.validate(&self.id)?;
        self.proxy.validate()?;
        Ok(())
    }

    /// Converts this station profile into the `StationMetadata` payload sent in `CONTROL_AUTH`.
    pub fn to_station_metadata(&self) -> StationMetadata {
        StationMetadata {
            station_id: self.id.clone(),
            station_name: self.name.clone(),
            group: self.group.clone(),
            nic_name: self.local_network.nic_name.clone(),
            allowed_ethertypes: self
                .local_network
                .allowed_ethertypes
                .iter()
                .map(|et| et.as_u16())
                .collect(),
            allowed_tcp_ports: self.local_network.allowed_tcp_ports.clone(),
        }
    }
}

/// Root schema for `stations.json` supporting multiple remote stations (Section 2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StationsConfig {
    pub version: String,
    pub global_settings: GlobalSettings,
    pub stations: Vec<StationProfile>,
}

impl StationsConfig {
    /// Parses and validates a `stations.json` string.
    pub fn from_json_str(input: &str) -> Result<Self, CoreError> {
        let config: Self = serde_json::from_str(input)?;
        config.validate()?;
        Ok(config)
    }

    /// Serializes this configuration to pretty-printed JSON after validating invariants.
    pub fn to_json_string_pretty(&self) -> Result<String, CoreError> {
        self.validate()?;
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Loads and validates `stations.json` from disk.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let content = fs::read_to_string(path)?;
        Self::from_json_str(&content)
    }

    /// Validates and writes `stations.json` to disk.
    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), CoreError> {
        let serialized = self.to_json_string_pretty()?;
        fs::write(path, serialized)?;
        Ok(())
    }

    /// Validates schema version, global settings, station profiles, and station ID uniqueness.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.version != STATIONS_CONFIG_VERSION {
            return Err(CoreError::Validation(format!(
                "unsupported stations.json version '{}'; expected '{}'",
                self.version, STATIONS_CONFIG_VERSION
            )));
        }
        self.global_settings.validate()?;

        let mut seen_ids = std::collections::HashSet::with_capacity(self.stations.len());
        for station in &self.stations {
            station.validate()?;
            if !seen_ids.insert(station.id.as_str()) {
                return Err(CoreError::DuplicateStationId(station.id.clone()));
            }
        }
        Ok(())
    }

    /// Looks up a station profile by its unique identifier.
    pub fn find_station(&self, station_id: &str) -> Option<&StationProfile> {
        self.stations.iter().find(|s| s.id == station_id)
    }

    /// Validates and appends a new station profile, rejecting duplicate IDs.
    pub fn add_station(&mut self, profile: StationProfile) -> Result<(), CoreError> {
        profile.validate()?;
        if self.find_station(&profile.id).is_some() {
            return Err(CoreError::DuplicateStationId(profile.id));
        }
        self.stations.push(profile);
        Ok(())
    }
}
