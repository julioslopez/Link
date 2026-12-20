//! Per-station isolated TLS 1.3 / mTLS credential loading, X.509 validation,
//! environment/relative path resolution, and handshake error classification.

use std::fmt;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::CertifiedKey;
use rustls::{AlertDescription, CertificateError, ClientConfig, RootCertStore, ServerConfig};
use thiserror::Error;
use x509_parser::prelude::FromDer;

use crate::traits::TlsConfigProvider;
use crate::StationAuth;

/// Distinguishes which credential file failed during mTLS loading or validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    ClientCert,
    ClientKey,
    CaCert,
    ServerCert,
    ServerKey,
}

impl fmt::Display for CredentialKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientCert => write!(f, "client certificate"),
            Self::ClientKey => write!(f, "client private key"),
            Self::CaCert => write!(f, "trusted CA certificate"),
            Self::ServerCert => write!(f, "server certificate"),
            Self::ServerKey => write!(f, "server private key"),
        }
    }
}

/// Clear, actionable TLS/mTLS configuration and handshake errors.
#[derive(Debug, Error)]
pub enum TlsError {
    #[error("environment variable '{var}' referenced in path '{raw_path}' is not set")]
    MissingEnvVar { var: String, raw_path: String },

    #[error("{kind} file not found at '{path}'")]
    FileNotFound { kind: CredentialKind, path: PathBuf },

    #[error("failed to read {kind} at '{path}': {source}")]
    Io {
        kind: CredentialKind,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid PEM {kind} at '{path}': {reason}")]
    InvalidCertificatePem {
        kind: CredentialKind,
        path: PathBuf,
        reason: String,
    },

    #[error("invalid private key at '{path}': {reason}")]
    InvalidPrivateKey { path: PathBuf, reason: String },

    #[error("private key '{key_path}' does not match certificate '{cert_path}': {reason}")]
    KeyCertMismatch {
        cert_path: PathBuf,
        key_path: PathBuf,
        reason: String,
    },

    #[error("{kind} '{subject}' (at '{path}') expired at {not_after}")]
    CertificateExpired {
        kind: CredentialKind,
        path: PathBuf,
        subject: String,
        not_after: String,
    },

    #[error("{kind} '{subject}' (at '{path}') is not valid before {not_before}")]
    CertificateNotYetValid {
        kind: CredentialKind,
        path: PathBuf,
        subject: String,
        not_before: String,
    },

    #[error("CA verification mismatch: {reason}")]
    CaMismatch { reason: String },

    #[error("server hostname mismatch for '{expected_host}': {reason}")]
    HostnameMismatch {
        expected_host: String,
        reason: String,
    },

    #[error("invalid TLS server name '{host}': {reason}")]
    InvalidServerName { host: String, reason: String },

    #[error("failed to build isolated TLS 1.3 configuration: {0}")]
    ConfigBuild(String),

    #[error("TLS handshake failed: {0}")]
    HandshakeFailed(String),
}

/// Expands `${VAR}`, `$VAR`, and `%VAR%` environment references in a credential path
/// and resolves relative paths against `base_dir` (when provided).
pub fn resolve_credential_path(
    raw_path: &Path,
    base_dir: Option<&Path>,
) -> Result<PathBuf, TlsError> {
    let raw_str = raw_path.to_string_lossy();
    let expanded = expand_env_vars(&raw_str)?;
    let expanded_path = PathBuf::from(expanded);

    if expanded_path.is_relative() {
        if let Some(base) = base_dir {
            return Ok(base.join(expanded_path));
        }
    }
    Ok(expanded_path)
}

fn expand_env_vars(input: &str) -> Result<String, TlsError> {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        match chars[i] {
            '$' if i + 1 < chars.len() && chars[i + 1] == '{' => {
                if let Some(end_offset) = chars[i + 2..].iter().position(|&c| c == '}') {
                    let var_name: String = chars[i + 2..i + 2 + end_offset].iter().collect();
                    let value = std::env::var(&var_name).map_err(|_| TlsError::MissingEnvVar {
                        var: var_name,
                        raw_path: input.to_string(),
                    })?;
                    out.push_str(&value);
                    i += 3 + end_offset;
                } else {
                    out.push('$');
                    i += 1;
                }
            }
            '$' if i + 1 < chars.len()
                && (chars[i + 1].is_ascii_alphabetic() || chars[i + 1] == '_') =>
            {
                let start = i + 1;
                let mut end = start;
                while end < chars.len()
                    && (chars[end].is_ascii_alphanumeric() || chars[end] == '_')
                {
                    end += 1;
                }
                let var_name: String = chars[start..end].iter().collect();
                let value = std::env::var(&var_name).map_err(|_| TlsError::MissingEnvVar {
                    var: var_name,
                    raw_path: input.to_string(),
                })?;
                out.push_str(&value);
                i = end;
            }
            '%' if i + 1 < chars.len() => {
                if let Some(end_offset) = chars[i + 1..].iter().position(|&c| c == '%') {
                    let candidate: String = chars[i + 1..i + 1 + end_offset].iter().collect();
                    if !candidate.is_empty()
                        && candidate
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        let value =
                            std::env::var(&candidate).map_err(|_| TlsError::MissingEnvVar {
                                var: candidate,
                                raw_path: input.to_string(),
                            })?;
                        out.push_str(&value);
                        i += 2 + end_offset;
                        continue;
                    }
                }
                out.push('%');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }

    Ok(out)
}

/// Loads one or more X.509 PEM certificates from disk and verifies their validity window.
pub fn load_pem_certs(
    path: &Path,
    kind: CredentialKind,
) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let file = open_credential_file(path, kind)?;
    let mut reader = BufReader::new(file);

    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError::InvalidCertificatePem {
            kind,
            path: path.to_path_buf(),
            reason: e.to_string(),
        })?;

    if certs.is_empty() {
        return Err(TlsError::InvalidCertificatePem {
            kind,
            path: path.to_path_buf(),
            reason: "no PEM CERTIFICATE blocks found".into(),
        });
    }

    for cert in &certs {
        validate_x509_time_window(cert, path, kind)?;
    }

    Ok(certs)
}

/// Loads a single PEM private key (PKCS#8, RSA PKCS#1, or SEC1 EC) from disk.
pub fn load_private_key(
    path: &Path,
    kind: CredentialKind,
) -> Result<PrivateKeyDer<'static>, TlsError> {
    let file = open_credential_file(path, kind)?;
    let mut reader = BufReader::new(file);

    match rustls_pemfile::private_key(&mut reader) {
        Ok(Some(key)) => Ok(key),
        Ok(None) => Err(TlsError::InvalidPrivateKey {
            path: path.to_path_buf(),
            reason: "no PEM private key block found".into(),
        }),
        Err(e) => Err(TlsError::InvalidPrivateKey {
            path: path.to_path_buf(),
            reason: e.to_string(),
        }),
    }
}

fn open_credential_file(path: &Path, kind: CredentialKind) -> Result<File, TlsError> {
    File::open(path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            TlsError::FileNotFound {
                kind,
                path: path.to_path_buf(),
            }
        } else {
            TlsError::Io {
                kind,
                path: path.to_path_buf(),
                source,
            }
        }
    })
}

fn validate_x509_time_window(
    cert_der: &CertificateDer<'_>,
    path: &Path,
    kind: CredentialKind,
) -> Result<(), TlsError> {
    let (_, cert) =
        x509_parser::certificate::X509Certificate::from_der(cert_der.as_ref()).map_err(|e| {
            TlsError::InvalidCertificatePem {
                kind,
                path: path.to_path_buf(),
                reason: format!("DER X.509 parse error: {e}"),
            }
        })?;

    let now_ts = Utc::now().timestamp();
    let validity = cert.validity();
    let subject = cert.subject().to_string();

    if now_ts > validity.not_after.timestamp() {
        return Err(TlsError::CertificateExpired {
            kind,
            path: path.to_path_buf(),
            subject,
            not_after: validity.not_after.to_string(),
        });
    }
    if now_ts < validity.not_before.timestamp() {
        return Err(TlsError::CertificateNotYetValid {
            kind,
            path: path.to_path_buf(),
            subject,
            not_before: validity.not_before.to_string(),
        });
    }
    Ok(())
}

fn verify_cert_and_key_match(
    certs: &[CertificateDer<'static>],
    key: &PrivateKeyDer<'static>,
    cert_path: &Path,
    key_path: &Path,
) -> Result<(), TlsError> {
    let signing_key =
        rustls::crypto::ring::sign::any_supported_type(key).map_err(|e| {
            TlsError::InvalidPrivateKey {
                path: key_path.to_path_buf(),
                reason: e.to_string(),
            }
        })?;

    let certified_key = CertifiedKey::new(certs.to_vec(), signing_key);
    certified_key.keys_match().map_err(|e| TlsError::KeyCertMismatch {
        cert_path: cert_path.to_path_buf(),
        key_path: key_path.to_path_buf(),
        reason: e.to_string(),
    })?;
    Ok(())
}

/// Per-station isolated TLS 1.3 mTLS configuration builder implementing [`TlsConfigProvider`].
///
/// Every call to [`IsolatedTlsProvider::build_station_client_config`] constructs a fresh
/// [`RootCertStore`] and [`ClientConfig`] scoped exclusively to that station's credentials,
/// guaranteeing zero shared trust stores or mixed identities across stations.
#[derive(Debug, Clone, Default)]
pub struct IsolatedTlsProvider {
    base_dir: Option<PathBuf>,
}

impl IsolatedTlsProvider {
    /// Creates a provider resolving relative paths against the current working directory.
    pub fn new() -> Self {
        Self { base_dir: None }
    }

    /// Creates a provider resolving relative credential paths against `base_dir`
    /// (typically the directory containing `stations.json`).
    pub fn with_base_dir(base_dir: impl Into<PathBuf>) -> Self {
        Self {
            base_dir: Some(base_dir.into()),
        }
    }

    pub fn base_dir(&self) -> Option<&Path> {
        self.base_dir.as_deref()
    }
}

impl TlsConfigProvider for IsolatedTlsProvider {
    type ClientConfig = Arc<ClientConfig>;
    type Error = TlsError;

    fn build_station_client_config(
        &self,
        auth: &StationAuth,
    ) -> Result<Self::ClientConfig, Self::Error> {
        let base = self.base_dir.as_deref();
        let ca_path = resolve_credential_path(&auth.ca_cert_path, base)?;
        let cert_path = resolve_credential_path(&auth.client_cert_path, base)?;
        let key_path = resolve_credential_path(&auth.client_key_path, base)?;

        let ca_certs = load_pem_certs(&ca_path, CredentialKind::CaCert)?;
        let client_certs = load_pem_certs(&cert_path, CredentialKind::ClientCert)?;
        let client_key = load_private_key(&key_path, CredentialKind::ClientKey)?;

        verify_cert_and_key_match(&client_certs, &client_key, &cert_path, &key_path)?;

        // Dedicated per-station trust store — never shared globally.
        let mut root_store = RootCertStore::empty();
        for ca_cert in ca_certs {
            root_store
                .add(ca_cert)
                .map_err(|e| TlsError::InvalidCertificatePem {
                    kind: CredentialKind::CaCert,
                    path: ca_path.clone(),
                    reason: e.to_string(),
                })?;
        }

        let provider = ring_crypto_provider();
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| TlsError::ConfigBuild(e.to_string()))?
            .with_root_certificates(root_store)
            .with_client_auth_cert(client_certs, client_key)
            .map_err(|e| TlsError::ConfigBuild(e.to_string()))?;

        Ok(Arc::new(config))
    }
}

/// Builds a TLS 1.3 mTLS [`ServerConfig`] requiring client certificates signed by `ca_cert_path`.
pub fn build_mtls_server_config(
    server_cert_path: &Path,
    server_key_path: &Path,
    client_ca_cert_path: &Path,
    base_dir: Option<&Path>,
) -> Result<Arc<ServerConfig>, TlsError> {
    let cert_path = resolve_credential_path(server_cert_path, base_dir)?;
    let key_path = resolve_credential_path(server_key_path, base_dir)?;
    let ca_path = resolve_credential_path(client_ca_cert_path, base_dir)?;

    let server_certs = load_pem_certs(&cert_path, CredentialKind::ServerCert)?;
    let server_key = load_private_key(&key_path, CredentialKind::ServerKey)?;
    let ca_certs = load_pem_certs(&ca_path, CredentialKind::CaCert)?;

    verify_cert_and_key_match(&server_certs, &server_key, &cert_path, &key_path)?;

    let mut client_roots = RootCertStore::empty();
    for ca_cert in ca_certs {
        client_roots
            .add(ca_cert)
            .map_err(|e| TlsError::InvalidCertificatePem {
                kind: CredentialKind::CaCert,
                path: ca_path.clone(),
                reason: e.to_string(),
            })?;
    }

    let provider = ring_crypto_provider();
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
            .build()
            .map_err(|e| TlsError::ConfigBuild(e.to_string()))?;

    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsError::ConfigBuild(e.to_string()))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_certs, server_key)
        .map_err(|e| TlsError::ConfigBuild(e.to_string()))?;

    Ok(Arc::new(config))
}

#[allow(deprecated)]
fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Converts a hostname or IP string into a validated rustls [`ServerName`].
pub fn parse_server_name(host: &str) -> Result<ServerName<'static>, TlsError> {
    let normalized = host.trim_start_matches('[').trim_end_matches(']');
    ServerName::try_from(normalized.to_string()).map_err(|e| TlsError::InvalidServerName {
        host: host.to_string(),
        reason: e.to_string(),
    })
}

/// Maps a runtime `tokio-rustls` / `std::io::Error` into a structured [`TlsError`]
/// distinguishing CA mismatch, hostname mismatch, expiration, and generic failures.
pub fn classify_tls_io_error(err: &std::io::Error, expected_host: &str) -> TlsError {
    if let Some(rustls_err) = err.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
        return classify_rustls_error(rustls_err, expected_host);
    }

    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("unknownca") || lower.contains("unknown ca") || lower.contains("unknownissuer")
    {
        return TlsError::CaMismatch { reason: msg };
    }
    if lower.contains("notvalidforname") || lower.contains("hostname") {
        return TlsError::HostnameMismatch {
            expected_host: expected_host.to_string(),
            reason: msg,
        };
    }
    if lower.contains("expired") {
        return TlsError::CertificateExpired {
            kind: CredentialKind::ServerCert,
            path: PathBuf::from(expected_host),
            subject: expected_host.to_string(),
            not_after: msg,
        };
    }

    TlsError::HandshakeFailed(msg)
}

/// Maps a [`rustls::Error`] into a structured [`TlsError`].
pub fn classify_rustls_error(err: &rustls::Error, expected_host: &str) -> TlsError {
    match err {
        rustls::Error::InvalidCertificate(cert_err) => match cert_err {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                TlsError::CertificateExpired {
                    kind: CredentialKind::ServerCert,
                    path: PathBuf::from(expected_host),
                    subject: expected_host.to_string(),
                    not_after: cert_err.to_string(),
                }
            }
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                TlsError::CertificateNotYetValid {
                    kind: CredentialKind::ServerCert,
                    path: PathBuf::from(expected_host),
                    subject: expected_host.to_string(),
                    not_before: cert_err.to_string(),
                }
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                TlsError::HostnameMismatch {
                    expected_host: expected_host.to_string(),
                    reason: cert_err.to_string(),
                }
            }
            CertificateError::UnknownIssuer
            | CertificateError::BadSignature
            | CertificateError::InvalidPurpose
            | CertificateError::InvalidPurposeContext { .. } => TlsError::CaMismatch {
                reason: cert_err.to_string(),
            },
            other => TlsError::HandshakeFailed(other.to_string()),
        },
        rustls::Error::AlertReceived(
            AlertDescription::UnknownCA
            | AlertDescription::BadCertificate
            | AlertDescription::CertificateRequired
            | AlertDescription::CertificateUnknown
            | AlertDescription::AccessDenied,
        ) => TlsError::CaMismatch {
            reason: err.to_string(),
        },
        rustls::Error::AlertReceived(AlertDescription::CertificateExpired) => {
            TlsError::CertificateExpired {
                kind: CredentialKind::ClientCert,
                path: PathBuf::from(expected_host),
                subject: expected_host.to_string(),
                not_after: err.to_string(),
            }
        }
        other => TlsError::HandshakeFailed(other.to_string()),
    }
}
