use super::{Plugin, TargetType};
use crate::core::read_json_limited;
use crate::models::{Finding, FindingSeverity};
use async_trait::async_trait;
use reqwest::{Client, redirect::Policy};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tracing::info;
use uuid::Uuid;

pub struct IpInfoPlugin;

const IP_INFO_MAX_BODY: usize = 256 * 1024;

#[async_trait]
impl Plugin for IpInfoPlugin {
    fn name(&self) -> &'static str {
        "ip_info"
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

        info!(plugin = "ip_info", scan_id = %scan_id, "Fetching IP intelligence");

        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .redirect(Policy::none())
            .build()?;

        // Use resolved IP if available (more accurate + prevents DNS rebinding)
        let query_target = if let Some(ip) = resolved_ip {
            ip.to_string()
        } else {
            domain.clone()
        };

        // ipwho.is is queried over HTTPS and needs no API key, so the target IP
        // is not leaked in cleartext the way an HTTP geo-IP endpoint would.
        let url = format!("https://ipwho.is/{}", query_target);
        if let Ok(res) = client.get(&url).send().await
            && let Ok(data) = read_json_limited::<serde_json::Value>(res, IP_INFO_MAX_BODY).await
            && data.get("success").and_then(|s| s.as_bool()) == Some(true)
        {
            let connection = data.get("connection");
            let asn = connection
                .and_then(|c| c.get("asn"))
                .and_then(|a| a.as_u64());
            let org = connection
                .and_then(|c| c.get("org"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let as_field = match (asn, org.is_empty()) {
                (Some(asn), false) => format!("AS{} {}", asn, org),
                (Some(asn), true) => format!("AS{}", asn),
                (None, _) => String::new(),
            };

            // Normalize to the shape the dashboard already renders for
            // `ip_intelligence` findings, so the UI is provider-agnostic.
            let normalized = serde_json::json!({
                "query": data.get("ip").and_then(|v| v.as_str()).unwrap_or(query_target.as_str()),
                "country": data.get("country").and_then(|v| v.as_str()).unwrap_or(""),
                "regionName": data.get("region").and_then(|v| v.as_str()).unwrap_or(""),
                "city": data.get("city").and_then(|v| v.as_str()).unwrap_or(""),
                "isp": connection.and_then(|c| c.get("isp")).and_then(|v| v.as_str()).unwrap_or(""),
                "org": org,
                "as": as_field,
            });

            let finding = Finding {
                id: Uuid::new_v4(),
                scan_id,
                plugin_name: self.name().to_string(),
                finding_type: "ip_intelligence".to_string(),
                data: normalized,
                severity: FindingSeverity::Info,
                created_at: OffsetDateTime::now_utc(),
            };
            let _ = out_chan.send(finding).await;
        }

        Ok(())
    }
}
