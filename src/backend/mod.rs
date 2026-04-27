//! Firewall backend trait - defines the interface for all firewall backends

pub mod firewalld;
pub mod mock;
pub mod nftables;

use crate::models::{AuditLog, Rule, Zone};
use anyhow::Result;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Information about the current backend
#[derive(Debug, Clone)]
pub struct BackendInfo {
    /// Backend name (e.g., "firewalld", "nftables", "mock")
    pub name: String,
    /// Backend version
    pub version: String,
    /// Whether the backend is active/running
    pub active: bool,
    /// Whether we have write privileges
    pub can_write: bool,
}

/// A change to be applied to the firewall
#[derive(Debug, Clone)]
pub struct FirewallChange {
    /// Type of change
    pub change_type: ChangeType,
    /// Target of the change
    pub target: ChangeTarget,
    /// Optional data for the change
    pub data: serde_json::Value,
}

/// Type of change
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeType {
    AddRule,
    UpdateRule,
    DeleteRule,
    AddZone,
    UpdateZone,
    DeleteZone,
    EnableZone,
    DisableZone,
}

/// Target of a change
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeTarget {
    Rule(String),  // Rule ID
    Zone(String),  // Zone name
    Global,
}

/// Result of a dry-run operation
#[derive(Debug, Clone)]
pub struct DryRunResult {
    /// Whether the changes would succeed
    pub success: bool,
    /// Simulated output
    pub output: String,
    /// Any warnings
    pub warnings: Vec<String>,
    /// Any errors
    pub errors: Vec<String>,
}

/// Diff between current and proposed configuration
#[derive(Debug, Clone)]
pub struct ConfigDiff {
    /// Rules to be added
    pub added_rules: Vec<Rule>,
    /// Rules to be removed
    pub removed_rules: Vec<Rule>,
    /// Rules to be modified (old -> new)
    pub modified_rules: Vec<(Rule, Rule)>,
    /// Zones to be added
    pub added_zones: Vec<Zone>,
    /// Zones to be removed
    pub removed_zones: Vec<Zone>,
}

/// The main firewall backend trait
/// All backends (firewalld, nftables, mock) implement this
#[async_trait::async_trait]
pub trait FirewallBackend: Send + Sync {
    /// Get backend info
    async fn info(&self) -> BackendInfo;

    /// List all zones/chains
    async fn list_zones(&self) -> Result<Vec<Zone>>;

    /// Get a specific zone by name
    async fn get_zone(&self, name: &str) -> Result<Option<Zone>>;

    /// List all rules (optionally filtered by zone)
    async fn list_rules(&self, zone: Option<&str>) -> Result<Vec<Rule>>;

    /// Get a specific rule by ID
    async fn get_rule(&self, id: &str) -> Result<Option<Rule>>;

    /// Add a new rule
    async fn add_rule(&self, rule: &Rule, zone: &str) -> Result<()>;

    /// Update an existing rule
    async fn update_rule(&self, rule: &Rule) -> Result<()>;

    /// Delete a rule
    async fn delete_rule(&self, id: &str) -> Result<()>;

    /// Enable/disable a rule
    async fn set_rule_enabled(&self, id: &str, enabled: bool) -> Result<()>;

    /// Enable a zone
    async fn enable_zone(&self, name: &str) -> Result<()>;

    /// Disable a zone
    async fn disable_zone(&self, name: &str) -> Result<()>;

    /// Apply pending changes
    async fn apply(&self) -> Result<()>;

    /// Reload firewall configuration
    async fn reload(&self) -> Result<()>;

    /// Preview changes without applying (dry-run)
    async fn dry_run(&self, changes: &[FirewallChange]) -> Result<DryRunResult>;

    /// Get the diff between current and pending config
    async fn get_diff(&self) -> Result<ConfigDiff>;

    /// Check if backend is active/running
    async fn is_active(&self) -> Result<bool>;

    /// Get audit log (if supported)
    fn audit_log(&self) -> Option<&AuditLog>;
}

/// Shared state for the application
pub struct AppState {
    /// The active backend
    pub backend: Arc<dyn FirewallBackend>,
    /// Audit log
    pub audit_log: Arc<RwLock<AuditLog>>,
    /// Pending changes (not yet applied)
    pub pending_changes: Arc<RwLock<Vec<FirewallChange>>>,
}

impl AppState {
    pub fn new(backend: Arc<dyn FirewallBackend>) -> Self {
        Self {
            backend,
            audit_log: Arc::new(RwLock::new(AuditLog::new())),
            pending_changes: Arc::new(RwLock::new(Vec::new())),
        }
    }
}

// Re-export for convenience
// (Removed conflicting re-exports)

/// Available backend types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendType {
    /// Mock backend for dev/testing
    Mock,
    /// nftables backend
    Nftables,
    /// firewalld backend via D-Bus
    Firewalld,
}

impl BackendType {
    /// Create a backend instance
    pub fn create(&self) -> Arc<dyn FirewallBackend> {
        match self {
            BackendType::Mock => Arc::new(mock::MockBackend::new()),
            BackendType::Nftables => Arc::new(nftables::NftablesBackend::new()),
            BackendType::Firewalld => Arc::new(firewalld::FirewalldBackend::new()),
        }
    }
}

/// Auto-detect the best available backend
pub async fn detect_backend() -> BackendType {
    // Check for firewalld first
    if is_firewalld_available().await {
        return BackendType::Firewalld;
    }

    // Check for nftables
    if is_nftables_available().await {
        return BackendType::Nftables;
    }

    // Fallback to mock
    BackendType::Mock
}

async fn is_firewalld_available() -> bool {
    // Check if firewalld is on D-Bus
    match zbus::Connection::system().await {
        Ok(conn) => {
            // Minimal check: can we see the service?
            match conn.call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "NameHasOwner",
                &("org.fedoraproject.FirewallD1",),
            ).await {
                Ok(reply) => reply.body().deserialize::<bool>().unwrap_or(false),
                Err(_) => false,
            }
        }
        Err(_) => false,
    }
}

async fn is_nftables_available() -> bool {
    tokio::process::Command::new("nft")
        .arg("-v")
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}
