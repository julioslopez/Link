//! Library surface for `cli-ui`: decoupled reactive UI controller, profile CRUD store,
//! form validation, pre-save mTLS check, sanitized log viewer & OS diagnostics,
//! IPC client, and local loopback HTTP/SSE GUI server.

pub mod controller;
pub mod diagnostics;
pub mod ipc_client;
pub mod profile_store;
pub mod web_server;

pub use controller::{DashboardStatePayload, UiController, UiStreamEvent};
pub use diagnostics::{
    inspect_l2_diagnostics, sanitize_log_message, L2PrivilegeDiagnostic, UiLogEntry, UiLogLevel,
    UiLogStore, UiNetworkInterface,
};
pub use ipc_client::{send_ipc_command, IpcClientError};
pub use profile_store::{
    verify_tls_credentials, FormFieldError, ProfileStore, ProfileStoreError, StationFormInput,
    TlsVerifyRequest, TlsVerifyResult,
};
pub use web_server::{spawn_ui_server, UiServerHandle};
