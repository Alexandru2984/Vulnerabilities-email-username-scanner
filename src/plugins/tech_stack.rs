use super::{Plugin, TargetType};
use crate::core::{build_pinned_http_client, read_body_limited};
use crate::models::{Finding, FindingSeverity};
use async_trait::async_trait;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tracing::info;
use uuid::Uuid;

pub struct TechStackPlugin;

const TECH_MAX_BODY: usize = 2 * 1024 * 1024;

#[async_trait]
impl Plugin for TechStackPlugin {
    fn name(&self) -> &'static str {
        "tech_stack_detector"
    }

    fn supports_target(&self, target_type: TargetType) -> bool {
        matches!(target_type, TargetType::Domain | TargetType::Email)
    }

    async fn run(
        &self,
        scan_id: Uuid,
        target: &str,
        resolved_ip: Option<std::net::IpAddr>,
        target_type: TargetType,
        out_chan: mpsc::Sender<Finding>,
    ) -> anyhow::Result<()> {
        let domain = match target_type {
            TargetType::Domain => target.to_string(),
            TargetType::Email => target.split('@').next_back().unwrap_or(target).to_string(),
            TargetType::Username => return Ok(()),
        };

        info!(plugin = "tech_stack", scan_id = %scan_id, "Detecting technology stack");

        let resolved_ip = resolved_ip
            .ok_or_else(|| anyhow::anyhow!("Missing SSRF-validated IP for stack detection."))?;
        let client = build_pinned_http_client(&domain, resolved_ip, Duration::from_secs(10), true)?;

        let schemes = vec!["http", "https"];
        let mut detected_tech = Vec::new();

        for scheme in schemes {
            let url = format!("{}://{}", scheme, domain);
            let request = client.get(&url);

            if let Ok(res) = request.send().await {
                if let Some(server) = res.headers().get("server") {
                    let s = server.to_str().unwrap_or("").to_lowercase();
                    if s.contains("nginx") {
                        detected_tech.push("Nginx".to_string());
                    }
                    if s.contains("apache") {
                        detected_tech.push("Apache".to_string());
                    }
                    if s.contains("iis") {
                        detected_tech.push("IIS".to_string());
                    }
                }

                if let Some(x_powered_by) = res.headers().get("x-powered-by") {
                    let xp = x_powered_by.to_str().unwrap_or("").to_lowercase();
                    if xp.contains("php") {
                        detected_tech.push("PHP".to_string());
                    }
                    if xp.contains("express") {
                        detected_tech.push("Express.js".to_string());
                    }
                    if xp.contains("asp.net") {
                        detected_tech.push("ASP.NET".to_string());
                    }
                }

                if let Ok(body) = read_body_limited(res, TECH_MAX_BODY).await {
                    let b_lower = body.to_lowercase();
                    if b_lower.contains("wp-content") || b_lower.contains("wp-includes") {
                        detected_tech.push("WordPress".to_string());
                    }
                    if b_lower.contains("joomla") {
                        detected_tech.push("Joomla".to_string());
                    }
                    if b_lower.contains("data-reactroot") || b_lower.contains("_react") {
                        detected_tech.push("React".to_string());
                    }
                    if b_lower.contains("data-v-") || b_lower.contains("vue.js") {
                        detected_tech.push("Vue.js".to_string());
                    }
                    if b_lower.contains("ng-app") || b_lower.contains("ng-version") {
                        detected_tech.push("Angular".to_string());
                    }
                    if b_lower.contains("next/router") || b_lower.contains("_next/static") {
                        detected_tech.push("Next.js".to_string());
                    }
                }

                if !detected_tech.is_empty() {
                    detected_tech.sort();
                    detected_tech.dedup();

                    let finding = Finding {
                        id: Uuid::new_v4(),
                        scan_id,
                        plugin_name: self.name().to_string(),
                        finding_type: "tech_stack".to_string(),
                        data: serde_json::json!({
                            "url": format!("{}://{}", scheme, domain),
                            "technologies": detected_tech,
                        }),
                        severity: FindingSeverity::Info,
                        created_at: OffsetDateTime::now_utc(),
                    };
                    let _ = out_chan.send(finding).await;
                    break;
                }
            }
        }

        Ok(())
    }
}
