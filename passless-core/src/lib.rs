#[cfg(feature = "slot")]
pub mod addresses;
#[cfg(feature = "agent")]
pub mod agent;
pub mod audit_stdout;
pub mod config;
pub mod error;
pub mod metrics;
#[cfg(feature = "slot")]
pub mod slot;
#[cfg(feature = "slot")]
pub mod snapshot;
#[cfg(feature = "sync")]
pub mod sync;

#[cfg(feature = "agent")]
pub use agent::{
    AgentConfig, AgentMode, AgentProfileConfig, AgentStorageConfig, BoundedDuration, CredentialRef,
    DeviceIdentity, GrantId, IdError, Policy, PolicyDigest, PolicyError, PolicyParams,
    PrincipalSessionId, ProfileId, validate_rp_id,
};
#[cfg(feature = "agent")]
pub use config::{
    AdminAuditAction, AdminAuditExportFormat, AdminBrowserAction, AdminCredentialAction,
    AdminGrantAction, AdminGrantsAction, AdminPolicyAction, AdminPrincipalsAction,
    AdminProfileAction, AdminSessionsAction, AdminSyncAction, AdminSyncTarget, AgentAdminAction,
    AgentCommand, AgentCredentialAction, McpAdapter, McpAdapterKind, McpConfigTarget,
    McpInstallClient,
};
pub use config::{
    AgentSkillScope, AgentSkillTarget, AppConfig, Args, BackendConfig, ClientAction, Commands,
    ConfigAction, OutputFormat, PinAction, SecurityConfig,
};
pub use error::{Error, Result};
