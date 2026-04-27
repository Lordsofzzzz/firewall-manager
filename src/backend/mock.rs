//! Mock backend for development and testing

use crate::backend::{
    BackendInfo, ConfigDiff, DryRunResult, FirewallBackend, FirewallChange,
};
use crate::models::{AuditEntry, AuditLog, AuditOperation, Direction, Protocol,
                   Rule, RuleAction, Zone};
use anyhow::{bail, Result};
use std::sync::Arc;
use tokio::sync::RwLock;

/// Mock backend for development and testing
pub struct MockBackend {
    zones: Arc<RwLock<Vec<Zone>>>,
    rules: Arc<RwLock<Vec<Rule>>>,
    active: bool,
    can_write: bool,
    audit_log: Arc<RwLock<AuditLog>>,
}

impl MockBackend {
    pub fn new() -> Self {
        let backend = Self {
            zones: Arc::new(RwLock::new(Vec::new())),
            rules: Arc::new(RwLock::new(Vec::new())),
            active: true,
            can_write: true,
            audit_log: Arc::new(RwLock::new(AuditLog::new())),
        };
        // Initialize with some default data
        futures::executor::block_on(backend.init_defaults());
        backend
    }

    async fn init_defaults(&self) {
        // Default zones
        let zones = vec![
            Zone {
                id: "public".to_string(),
                name: "public".to_string(),
                description: Some("Public zone - untrusted networks".to_string()),
                enabled: true,
                default_action: RuleAction::Drop,
                interfaces: vec!["eth0".to_string()],
                services: vec!["ssh".to_string(), "dhcpv6-client".to_string()],
            },
            Zone {
                id: "internal".to_string(),
                name: "internal".to_string(),
                description: Some("Internal zone - trusted networks".to_string()),
                enabled: true,
                default_action: RuleAction::Accept,
                interfaces: vec!["eth1".to_string()],
                services: vec!["samba".to_string(), "mdns".to_string()],
            },
            Zone {
                id: "dmz".to_string(),
                name: "dmz".to_string(),
                description: Some("DMZ zone".to_string()),
                enabled: false,
                default_action: RuleAction::Drop,
                interfaces: vec![],
                services: vec![],
            },
        ];

        // Default rules
        let rules = vec![
            Rule {
                id: "rule-1".to_string(),
                name: Some("Allow SSH".to_string()),
                priority: 10,
                protocol: Protocol::Tcp,
                src_addr: None,
                src_port: None,
                dst_addr: None,
                dst_port: Some("22".to_string()),
                direction: Direction::Inbound,
                action: RuleAction::Accept,
                enabled: true,
                comment: Some("Allow SSH access".to_string()),
            },
            Rule {
                id: "rule-2".to_string(),
                name: Some("Allow HTTP".to_string()),
                priority: 20,
                protocol: Protocol::Tcp,
                src_addr: None,
                src_port: None,
                dst_addr: None,
                dst_port: Some("80".to_string()),
                direction: Direction::Inbound,
                action: RuleAction::Accept,
                enabled: true,
                comment: Some("Allow HTTP access".to_string()),
            },
            Rule {
                id: "rule-3".to_string(),
                name: Some("Drop all from 192.168.1.100".to_string()),
                priority: 30,
                protocol: Protocol::Any,
                src_addr: Some("192.168.1.100".to_string()),
                src_port: None,
                dst_addr: None,
                dst_port: None,
                direction: Direction::Inbound,
                action: RuleAction::Drop,
                enabled: true,
                comment: Some("Block suspicious host".to_string()),
            },
        ];

        // Initial load
        let mut z = self.zones.write().await;
        *z = zones;
        let mut r = self.rules.write().await;
        *r = rules;
    }
}

impl Default for MockBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl FirewallBackend for MockBackend {
    async fn info(&self) -> BackendInfo {
        BackendInfo {
            name: "mock".to_string(),
            version: "1.0.0".to_string(),
            active: self.active,
            can_write: self.can_write,
        }
    }

    async fn list_zones(&self) -> Result<Vec<Zone>> {
        let zones = self.zones.read().await;
        Ok(zones.clone())
    }

    async fn get_zone(&self, name: &str) -> Result<Option<Zone>> {
        let zones = self.zones.read().await;
        Ok(zones.iter().find(|z| z.name == name).cloned())
    }

    async fn list_rules(&self, zone: Option<&str>) -> Result<Vec<Rule>> {
        let rules = self.rules.read().await;
        // In mock, we don't really have zone association, so just return all
        // In real backends, this would filter by zone
        let result: Vec<Rule> = rules
            .iter()
            .filter(|r| zone.is_none() || r.enabled)
            .cloned()
            .collect();
        Ok(result)
    }

    async fn get_rule(&self, id: &str) -> Result<Option<Rule>> {
        let rules = self.rules.read().await;
        Ok(rules.iter().find(|r| r.id == id).cloned())
    }

    async fn add_rule(&self, rule: &Rule, _zone: &str) -> Result<()> {
        if !self.can_write {
            bail!("No write permission");
        }
        let mut rules = self.rules.write().await;
        rules.push(rule.clone());

        // Log to audit
        let entry = AuditEntry::new(AuditOperation::RuleCreated, "mock")
            .with_target(&rule.id)
            .with_details(format!("Added rule: {:?}", rule.name));
        let mut log = self.audit_log.write().await;
        log.append(entry);

        Ok(())
    }

    async fn update_rule(&self, rule: &Rule) -> Result<()> {
        if !self.can_write {
            bail!("No write permission");
        }
        let mut rules = self.rules.write().await;
        if let Some(existing) = rules.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule.clone();

            let entry = AuditEntry::new(AuditOperation::RuleUpdated, "mock")
                .with_target(&rule.id)
                .with_details(format!("Updated rule: {:?}", rule.name));
            let mut log = self.audit_log.write().await;
            log.append(entry);

            Ok(())
        } else {
            bail!("Rule not found: {}", rule.id);
        }
    }

    async fn delete_rule(&self, id: &str) -> Result<()> {
        if !self.can_write {
            bail!("No write permission");
        }
        let mut rules = self.rules.write().await;
        if let Some(pos) = rules.iter().position(|r| r.id == id) {
            rules.remove(pos);

            let entry = AuditEntry::new(AuditOperation::RuleDeleted, "mock")
                .with_target(id)
                .with_details("Deleted rule".to_string());
            let mut log = self.audit_log.write().await;
            log.append(entry);

            Ok(())
        } else {
            bail!("Rule not found: {}", id);
        }
    }

    async fn set_rule_enabled(&self, id: &str, enabled: bool) -> Result<()> {
        if !self.can_write {
            bail!("No write permission");
        }
        let mut rules = self.rules.write().await;
        if let Some(rule) = rules.iter_mut().find(|r| r.id == id) {
            rule.enabled = enabled;

            let op = if enabled {
                AuditOperation::RuleEnabled
            } else {
                AuditOperation::RuleDisabled
            };
            let entry = AuditEntry::new(op, "mock")
                .with_target(id)
                .with_details(format!("Rule {} {}", id, if enabled { "enabled" } else { "disabled" }));
            let mut log = self.audit_log.write().await;
            log.append(entry);

            Ok(())
        } else {
            bail!("Rule not found: {}", id);
        }
    }

    async fn enable_zone(&self, name: &str) -> Result<()> {
        if !self.can_write {
            bail!("No write permission");
        }
        let mut zones = self.zones.write().await;
        if let Some(zone) = zones.iter_mut().find(|z| z.name == name) {
            zone.enabled = true;

            let entry = AuditEntry::new(AuditOperation::ZoneEnabled, "mock")
                .with_target(name)
                .with_details("Zone enabled".to_string());
            let mut log = self.audit_log.write().await;
            log.append(entry);

            Ok(())
        } else {
            bail!("Zone not found: {}", name);
        }
    }

    async fn disable_zone(&self, name: &str) -> Result<()> {
        if !self.can_write {
            bail!("No write permission");
        }
        let mut zones = self.zones.write().await;
        if let Some(zone) = zones.iter_mut().find(|z| z.name == name) {
            zone.enabled = false;

            let entry = AuditEntry::new(AuditOperation::ZoneDisabled, "mock")
                .with_target(name)
                .with_details("Zone disabled".to_string());
            let mut log = self.audit_log.write().await;
            log.append(entry);

            Ok(())
        } else {
            bail!("Zone not found: {}", name);
        }
    }

    async fn apply(&self) -> Result<()> {
        if !self.can_write {
            bail!("No write permission");
        }
        // In mock, this is a no-op since we apply immediately
        let entry = AuditEntry::new(AuditOperation::ConfigApplied, "mock")
            .with_details("Applied configuration");
        let mut log = self.audit_log.write().await;
        log.append(entry);
        Ok(())
    }

    async fn reload(&self) -> Result<()> {
        // Re-initialize defaults
        self.init_defaults().await;
        let entry = AuditEntry::new(AuditOperation::ConfigReloaded, "mock")
            .with_details("Reloaded configuration");
        let mut log = self.audit_log.write().await;
        log.append(entry);
        Ok(())
    }

    async fn dry_run(&self, changes: &[FirewallChange]) -> Result<DryRunResult> {
        // Simulate a dry run
        let output = format!(
            "Would apply {} changes:\n{}",
            changes.len(),
            changes
                .iter()
                .map(|c| format!("  {:?} -> {:?}", c.change_type, c.target))
                .collect::<Vec<_>>()
                .join("\n")
        );

        let entry = AuditEntry::new(AuditOperation::DryRun, "mock")
            .with_details(&output);
        let mut log = self.audit_log.write().await;
        log.append(entry);

        Ok(DryRunResult {
            success: true,
            output,
            warnings: vec![],
            errors: vec![],
        })
    }

    async fn get_diff(&self) -> Result<ConfigDiff> {
        // In mock, no pending changes = empty diff
        Ok(ConfigDiff {
            added_rules: vec![],
            removed_rules: vec![],
            modified_rules: vec![],
            added_zones: vec![],
            removed_zones: vec![],
        })
    }

    async fn is_active(&self) -> Result<bool> {
        Ok(self.active)
    }

    fn audit_log(&self) -> Option<&AuditLog> {
        None
    }
}
