//! Unified Rule struct for firewall rules

use serde::{Deserialize, Serialize};

/// Protocol type for firewall rules
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

impl Default for Protocol {
    fn default() -> Self {
        Self::Any
    }
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Protocol::Tcp => write!(f, "tcp"),
            Protocol::Udp => write!(f, "udp"),
            Protocol::Icmp => write!(f, "icmp"),
            Protocol::Any => write!(f, "any"),
        }
    }
}

/// Action to take when a rule matches
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RuleAction {
    Accept,
    Drop,
    Reject,
    Log,
    Masquerade,
}

impl Default for RuleAction {
    fn default() -> Self {
        Self::Accept
    }
}

impl std::fmt::Display for RuleAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleAction::Accept => write!(f, "accept"),
            RuleAction::Drop => write!(f, "drop"),
            RuleAction::Reject => write!(f, "reject"),
            RuleAction::Log => write!(f, "log"),
            RuleAction::Masquerade => write!(f, "masquerade"),
        }
    }
}

/// A firewall rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    /// Unique identifier
    pub id: String,
    /// Rule name (optional, for user display)
    pub name: Option<String>,
    /// Priority/ordering (lower = earlier)
    pub priority: i32,
    /// Protocol
    pub protocol: Protocol,
    /// Source address (CIDR or IP, or empty for any)
    pub src_addr: Option<String>,
    /// Source port (or range like "80-443")
    pub src_port: Option<String>,
    /// Destination address
    pub dst_addr: Option<String>,
    /// Destination port (or range)
    pub dst_port: Option<String>,
    /// Inbound or outbound
    pub direction: Direction,
    /// What to do when matched
    pub action: RuleAction,
    /// Enable/disable this rule
    pub enabled: bool,
    /// Optional comment/description
    pub comment: Option<String>,
}

/// Direction of the rule
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

impl Default for Direction {
    fn default() -> Self {
        Self::Inbound
    }
}

impl std::fmt::Display for Direction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Direction::Inbound => write!(f, "in"),
            Direction::Outbound => write!(f, "out"),
        }
    }
}

impl Rule {
    /// Create a new rule with a generated ID
    pub fn new() -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: None,
            priority: 0,
            protocol: Protocol::default(),
            src_addr: None,
            src_port: None,
            dst_addr: None,
            dst_port: None,
            direction: Direction::default(),
            action: RuleAction::default(),
            enabled: true,
            comment: None,
        }
    }
}

impl Default for Rule {
    fn default() -> Self {
        Self::new()
    }
}
