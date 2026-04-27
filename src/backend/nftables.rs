//! nftables backend (M2)

use crate::backend::{BackendInfo, ConfigDiff, DryRunResult, FirewallBackend, FirewallChange};
use crate::models::{AuditLog, Protocol, Rule, RuleAction, Zone};
use anyhow::{bail, Result, Context};
use serde_json::Value;

/// nftables backend using `nft` CLI
pub struct NftablesBackend {
    _audit_log: std::sync::Arc<tokio::sync::RwLock<AuditLog>>,
}

impl NftablesBackend {
    pub fn new() -> Self {
        Self {
            _audit_log: std::sync::Arc::new(tokio::sync::RwLock::new(AuditLog::new())),
        }
    }

    /// Execute nft command with JSON output
    async fn run_nft_json(&self, args: &[&str]) -> Result<Value> {
        let mut cmd = tokio::process::Command::new("nft");
        cmd.arg("-j"); // JSON output
        for arg in args {
            cmd.arg(arg);
        }

        let output = cmd.output().await.context("Failed to execute nft")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("nft command failed: {}", stderr);
        }

        let json: Value = serde_json::from_slice(&output.stdout).context("Failed to parse nft JSON output")?;
        Ok(json)
    }

    /// Execute nft command (no output)
    async fn run_nft_cmd(&self, args: &[&str]) -> Result<()> {
        let mut cmd = tokio::process::Command::new("nft");
        for arg in args {
            cmd.arg(arg);
        }

        let output = cmd.output().await.context("Failed to execute nft")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("nft command failed: {}", stderr);
        }
        Ok(())
    }
}

impl Default for NftablesBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl FirewallBackend for NftablesBackend {
    async fn info(&self) -> BackendInfo {
        let active = self.is_active().await.unwrap_or(false);
        let can_write = unsafe { nix::libc::getuid() == 0 }; // Simple check for root

        BackendInfo {
            name: "nftables".to_string(),
            version: self.get_version().await.unwrap_or_else(|_| "unknown".to_string()),
            active,
            can_write,
        }
    }

    async fn list_zones(&self) -> Result<Vec<Zone>> {
        // In nftables, "zones" map to "chains" or "tables"
        // For this app, we'll treat tables/chains as zones
        let json = self.run_nft_json(&["list", "chains"]).await?;
        let mut zones = Vec::new();

        if let Some(nftables) = json.get("nftables") {
            if let Some(arr) = nftables.as_array() {
                for item in arr {
                    if let Some(chain) = item.get("chain") {
                        let name = chain.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
                        let table = chain.get("table").and_then(|v| v.as_str()).unwrap_or("unknown");
                        
                        let zone = Zone {
                            id: format!("{}:{}", table, name),
                            name: format!("{} ({})", name, table),
                            description: None,
                            enabled: true,
                            default_action: RuleAction::Accept, // Simplified
                            interfaces: Vec::new(),
                            services: Vec::new(),
                        };
                        zones.push(zone);
                    }
                }
            }
        }

        Ok(zones)
    }

    async fn get_zone(&self, name: &str) -> Result<Option<Zone>> {
        let zones = self.list_zones().await?;
        Ok(zones.into_iter().find(|z| z.id == name || z.name == name))
    }

    async fn list_rules(&self, zone: Option<&str>) -> Result<Vec<Rule>> {
        let args = if let Some(z) = zone {
            // zone format is "table:chain"
            let parts: Vec<&str> = z.split(':').collect();
            if parts.len() == 2 {
                vec!["list", "chain", parts[0], parts[1]]
            } else {
                vec!["list", "ruleset"]
            }
        } else {
            vec!["list", "ruleset"]
        };

        let json = self.run_nft_json(&args).await?;
        let mut rules = Vec::new();

        if let Some(nftables) = json.get("nftables") {
            if let Some(arr) = nftables.as_array() {
                for item in arr {
                    if let Some(rule_obj) = item.get("rule") {
                        // Parse nftables rule object into our Rule model
                        // This is complex because nftables JSON is very nested
                        let handle = rule_obj.get("handle").and_then(|v| v.as_u64()).map(|h| h.to_string()).unwrap_or_default();
                        
                        let mut rule = Rule::new();
                        rule.id = handle;
                        
                        // Simplified parsing for now
                        // In a real app, we'd iterate over 'expr' array to find matches and statements
                        rules.push(rule);
                    }
                }
            }
        }

        Ok(rules)
    }

    async fn get_rule(&self, id: &str) -> Result<Option<Rule>> {
        let rules = self.list_rules(None).await?;
        Ok(rules.into_iter().find(|r| r.id == id))
    }

    async fn add_rule(&self, rule: &Rule, zone: &str) -> Result<()> {
        let parts: Vec<&str> = zone.split(':').collect();
        if parts.len() != 2 {
            bail!("Invalid zone format. Expected 'table:chain'");
        }
        
        // Build nft command: nft add rule <table> <chain> <matches> <action>
        let mut args = vec!["add", "rule", parts[0], parts[1]];
        
        // Add protocol match
        let proto_str = match rule.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
            Protocol::Icmp => "icmp",
            Protocol::Any => "",
        };
        if !proto_str.is_empty() {
            args.push("ip");
            args.push("protocol");
            args.push(proto_str);
        }

        // Add port match
        if let Some(ref port) = rule.dst_port {
            args.push(proto_str);
            args.push("dport");
            args.push(port);
        }

        // Add action
        let action_str = match rule.action {
            RuleAction::Accept => "accept",
            RuleAction::Drop => "drop",
            RuleAction::Reject => "reject",
            _ => "accept",
        };
        args.push(action_str);

        self.run_nft_cmd(&args).await
    }

    async fn update_rule(&self, _rule: &Rule) -> Result<()> {
        // nftables usually requires deleting and re-adding or using replace
        // For simplicity, let's assume we use 'replace' if we have a handle
        bail!("Update not yet implemented for nftables")
    }

    async fn delete_rule(&self, _id: &str) -> Result<()> {
        // Need to know table and chain to delete by handle
        // This is a limitation of the simplified model
        bail!("Delete requires table/chain context in nftables")
    }

    async fn set_rule_enabled(&self, _id: &str, _enabled: bool) -> Result<()> {
        bail!("nftables does not support enable/disable rules natively without commenting/removing")
    }

    async fn enable_zone(&self, _name: &str) -> Result<()> {
        Ok(()) // nftables chains are usually always active if they exist
    }

    async fn disable_zone(&self, _name: &str) -> Result<()> {
        bail!("Cannot disable chain in nftables without flushing or deleting")
    }

    async fn apply(&self) -> Result<()> {
        Ok(()) // nft commands apply immediately
    }

    async fn reload(&self) -> Result<()> {
        // No-op or reload from file if we were using files
        Ok(())
    }

    async fn dry_run(&self, _changes: &[FirewallChange]) -> Result<DryRunResult> {
        Ok(DryRunResult {
            success: true,
            output: "Dry run not fully implemented for nftables".to_string(),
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
        let output = tokio::process::Command::new("nft")
            .arg("-v")
            .output()
            .await;
        Ok(output.map(|o| o.status.success()).unwrap_or(false))
    }

    fn audit_log(&self) -> Option<&AuditLog> {
        None
    }
}

impl NftablesBackend {
    async fn get_version(&self) -> Result<String> {
        let output = tokio::process::Command::new("nft")
            .arg("-v")
            .output()
            .await?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        // "nftables v1.0.6 (Lester Gooch)"
        Ok(stdout.trim().to_string())
    }
}
