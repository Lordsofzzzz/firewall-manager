//! Zone/Chain abstraction for firewall backends

use serde::{Deserialize, Serialize};

/// A zone or chain in the firewall
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Zone {
    /// Unique identifier
    pub id: String,
    /// Display name
    pub name: String,
    /// Description
    pub description: Option<String>,
    /// Whether this zone is active/enabled
    pub enabled: bool,
    /// Default action for this zone
    pub default_action: crate::models::rule::RuleAction,
    /// Interfaces assigned to this zone (firewalld specific)
    pub interfaces: Vec<String>,
    /// Services allowed in this zone (firewalld specific)
    pub services: Vec<String>,
}

impl Zone {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.into(),
            description: None,
            enabled: true,
            default_action: crate::models::rule::RuleAction::Drop,
            interfaces: Vec::new(),
            services: Vec::new(),
        }
    }
}
