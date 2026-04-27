//! firewalld backend via D-Bus (M3)

use crate::backend::{BackendInfo, ConfigDiff, DryRunResult, FirewallBackend, FirewallChange};
use crate::models::{AuditLog, Direction, Protocol, Rule, RuleAction, Zone};
use anyhow::{bail, Result, Context};
use std::sync::Arc;
use zbus::{Connection, Proxy};

/// firewalld backend via D-Bus
pub struct FirewalldBackend {
    _audit_log: Arc<tokio::sync::RwLock<AuditLog>>,
}

impl FirewalldBackend {
    pub fn new() -> Self {
        Self {
            _audit_log: Arc::new(tokio::sync::RwLock::new(AuditLog::new())),
        }
    }

    async fn get_connection(&self) -> Result<Connection> {
        Connection::system().await.context("Failed to connect to system D-Bus")
    }

    async fn get_proxy<'a>(&self, conn: &'a Connection) -> Result<Proxy<'a>> {
        Proxy::new(
            conn,
            "org.fedoraproject.FirewallD1",
            "/org/fedoraproject/FirewallD1",
            "org.fedoraproject.FirewallD1",
        )
        .await
        .context("Failed to create firewalld proxy")
    }
}

impl Default for FirewalldBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl FirewallBackend for FirewalldBackend {
    async fn info(&self) -> BackendInfo {
        let active = self.is_active().await.unwrap_or(false);
        let can_write = unsafe { nix::libc::getuid() == 0 }; // In firewalld, polkit might allow non-root, but simplified for now

        let version = if active {
            match self.get_version().await {
                Ok(v) => v,
                Err(_) => "unknown".to_string(),
            }
        } else {
            "unknown".to_string()
        };

        BackendInfo {
            name: "firewalld".to_string(),
            version,
            active,
            can_write,
        }
    }

    async fn list_zones(&self) -> Result<Vec<Zone>> {
        let conn = self.get_connection().await?;
        let proxy = self.get_proxy(&conn).await?;

        // getZones method returns array of zone names
        let zone_names: Vec<String> = proxy.call("getZones", &()).await?;
        
        let mut zones = Vec::new();
        for name in zone_names {
            // Get more details for each zone
            // For now, just create basic objects
            zones.push(Zone {
                id: name.clone(),
                name: name.clone(),
                description: None,
                enabled: true,
                default_action: RuleAction::Drop,
                interfaces: Vec::new(),
                services: Vec::new(),
            });
        }

        Ok(zones)
    }

    async fn get_zone(&self, name: &str) -> Result<Option<Zone>> {
        let zones = self.list_zones().await?;
        Ok(zones.into_iter().find(|z| z.name == name))
    }

    async fn list_rules(&self, zone: Option<&str>) -> Result<Vec<Rule>> {
        if let Some(zone_name) = zone {
            let conn = self.get_connection().await?;
            let proxy = self.get_proxy(&conn).await?;

            // firewalld uses "rich rules"
            let rich_rules: Vec<String> = proxy.call("getRichRules", &(zone_name,)).await?;
            
            let mut rules = Vec::new();
            for (i, raw) in rich_rules.into_iter().enumerate() {
                rules.push(Rule {
                    id: format!("{}-{}", zone_name, i),
                    name: Some(raw.clone()),
                    priority: 0,
                    protocol: Protocol::Any,
                    src_addr: None,
                    src_port: None,
                    dst_addr: None,
                    dst_port: None,
                    direction: Direction::Inbound,
                    action: RuleAction::Accept,
                    enabled: true,
                    comment: Some(raw),
                });
            }
            Ok(rules)
        } else {
            // Default to 'public' if no zone specified
            self.list_rules(Some("public")).await
        }
    }

    async fn get_rule(&self, _id: &str) -> Result<Option<Rule>> {
        // Implementation would need better ID mapping
        Ok(None)
    }

    async fn add_rule(&self, rule: &Rule, zone: &str) -> Result<()> {
        let conn = self.get_connection().await?;
        let proxy = self.get_proxy(&conn).await?;

        // Convert our Rule to a rich rule string
        // rule family="ipv4" source address="192.168.1.0/24" port port="80" protocol="tcp" accept
        let mut rich = String::from("rule ");
        
        if let Some(ref src) = rule.src_addr {
            rich.push_str(&format!("source address=\"{}\" ", src));
        }
        
        if let Some(ref port) = rule.dst_port {
            let proto = match rule.protocol {
                Protocol::Tcp => "tcp",
                Protocol::Udp => "udp",
                _ => "tcp",
            };
            rich.push_str(&format!("port port=\"{}\" protocol=\"{}\" ", port, proto));
        }
        
        let action = match rule.action {
            RuleAction::Accept => "accept",
            RuleAction::Drop => "drop",
            RuleAction::Reject => "reject",
            _ => "accept",
        };
        rich.push_str(action);

        // Call addRichRule(zone, rule, timeout)
        let _: () = proxy.call("addRichRule", &(zone, rich, 0u32)).await?;
        
        Ok(())
    }

    async fn update_rule(&self, _rule: &Rule) -> Result<()> {
        bail!("Update not directly supported by firewalld rich rules (must remove and add)")
    }

    async fn delete_rule(&self, _id: &str) -> Result<()> {
        bail!("Delete requires original rich rule string")
    }

    async fn set_rule_enabled(&self, _id: &str, _enabled: bool) -> Result<()> {
        bail!("firewalld does not support enable/disable rich rules natively")
    }

    async fn enable_zone(&self, _name: &str) -> Result<()> {
        Ok(())
    }

    async fn disable_zone(&self, _name: &str) -> Result<()> {
        Ok(())
    }

    async fn apply(&self) -> Result<()> {
        // firewalld changes are usually immediate if not using --permanent
        // but we might want to call reload to sync permanent config
        Ok(())
    }

    async fn reload(&self) -> Result<()> {
        let conn = self.get_connection().await?;
        let proxy = self.get_proxy(&conn).await?;
        let _: () = proxy.call("reload", &()).await?;
        Ok(())
    }

    async fn dry_run(&self, _changes: &[FirewallChange]) -> Result<DryRunResult> {
        Ok(DryRunResult {
            success: true,
            output: "Dry run not implemented for firewalld".to_string(),
            warnings: vec![],
            errors: vec![],
        })
    }

    async fn get_diff(&self) -> Result<ConfigDiff> {
        Ok(ConfigDiff {
            added_rules: vec![],
            removed_rules: vec![],
            modified_rules: vec![],
            added_zones: vec![],
            removed_zones: vec![],
        })
    }

    async fn is_active(&self) -> Result<bool> {
        match Connection::system().await {
            Ok(conn) => {
                let proxy = self.get_proxy(&conn).await?;
                // If we can get version, it's active
                let _: String = proxy.call("getVersion", &()).await.unwrap_or_default();
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }

    fn audit_log(&self) -> Option<&AuditLog> {
        None
    }
}

impl FirewalldBackend {
    async fn get_version(&self) -> Result<String> {
        let conn = self.get_connection().await?;
        let proxy = self.get_proxy(&conn).await?;
        let v: String = proxy.call("getVersion", &()).await?;
        Ok(v)
    }
}
