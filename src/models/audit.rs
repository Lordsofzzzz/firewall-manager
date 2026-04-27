//! Audit log entry for tracking firewall changes

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Type of operation that was performed
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuditOperation {
    RuleCreated,
    RuleUpdated,
    RuleDeleted,
    RuleEnabled,
    RuleDisabled,
    ZoneCreated,
    ZoneUpdated,
    ZoneDeleted,
    ZoneEnabled,
    ZoneDisabled,
    ConfigApplied,
    ConfigReloaded,
    DryRun,
}

/// Result of an audit operation
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuditResult {
    Success,
    Failure(String),
}

impl std::fmt::Display for AuditResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuditResult::Success => write!(f, "success"),
            AuditResult::Failure(msg) => write!(f, "failed: {}", msg),
        }
    }
}

/// An audit log entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Unique ID for this entry
    pub id: String,
    /// Timestamp of the operation
    pub timestamp: DateTime<Utc>,
    /// Operation that was performed
    pub operation: AuditOperation,
    /// Target of the operation (e.g., rule ID, zone name)
    pub target: Option<String>,
    /// Details about what changed
    pub details: Option<String>,
    /// Result of the operation
    pub result: AuditResult,
    /// User who performed the operation
    pub user: Option<String>,
    /// Backend that was used
    pub backend: String,
}

impl AuditEntry {
    /// Create a new audit entry
    pub fn new(
        operation: AuditOperation,
        backend: impl Into<String>,
    ) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            operation,
            target: None,
            details: None,
            result: AuditResult::Success,
            user: None,
            backend: backend.into(),
        }
    }

    /// Set the target of this operation
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    /// Set details about this operation
    pub fn with_details(mut self, details: impl Into<String>) -> Self {
        self.details = Some(details.into());
        self
    }

    /// Set the result of this operation
    pub fn with_result(mut self, result: AuditResult) -> Self {
        self.result = result;
        self
    }

    /// Set the user who performed this operation
    pub fn with_user(mut self, user: impl Into<String>) -> Self {
        self.user = Some(user.into());
        self
    }
}

/// In-memory audit log (for simplicity; could be persisted)
#[derive(Debug, Default)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Add an entry to the audit log
    pub fn append(&mut self, entry: AuditEntry) {
        self.entries.push(entry);
    }

    /// Get all entries
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Get entries for a specific target
    pub fn entries_for_target(&self, target: &str) -> Vec<&AuditEntry> {
        self.entries
            .iter()
            .filter(|e| e.target.as_deref() == Some(target))
            .collect()
    }
}
