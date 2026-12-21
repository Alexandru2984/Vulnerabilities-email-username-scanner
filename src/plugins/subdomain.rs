use super::{Plugin, TargetType};
use crate::core::{read_json_limited, validate_target};
use crate::models::{Finding, FindingSeverity};
use async_trait::async_trait;
use serde::Deserialize;
use std::collections::HashSet;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tracing::{info, warn};
use uuid::Uuid;

pub struct CrtShPlugin;

const CRTSH_MAX_BODY: usize = 5 * 1024 * 1024;
const MAX_SUBDOMAIN_FINDINGS: usize = 2_000;

#[derive(Deserialize, Debug)]
struct CrtShEntry {
    name_value: String,
}

#[async_trait]
impl Plugin for CrtShPlugin {
    fn name(&self) -> &'static str {
        "subdomain_crtsh"
    }

    fn supports_target(&self, target_type: TargetType) -> bool {
        matches!(target_type, TargetType::Domain | TargetType::Email)
    }

    async fn run(
        &self,
        scan_id: Uuid,
        target: &str,
        _resolved_ip: Option<std::net::IpAddr>,
        target_type: TargetType,
        out_chan: mpsc::Sender<Finding>,
    ) -> anyhow::Result<()> {
        let domain = match target_type {
            TargetType::Domain => target.to_string(),
            TargetType::Email => target.split('@').next_back().unwrap_or(target).to_string(),
            TargetType::Username => return Ok(()),
        };

        info!(plugin = "subdomain_crtsh", scan_id = %scan_id, "Querying Certificate Transparency logs");

        // URL-encode the domain to prevent query parameter injection
        let domain = domain.to_ascii_lowercase();
        let encoded_domain = urlencoding::encode(&domain);
        let url = format!("https://crt.sh/?q={}&output=json", encoded_domain);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        let res = client.get(&url).send().await?;

        if !res.status().is_success() {
            warn!(status = %res.status(), "Crt.sh returned non-success status");
            return Ok(());
        }

        let entries: Vec<CrtShEntry> = read_json_limited(res, CRTSH_MAX_BODY).await?;
        let mut subdomains = HashSet::new();

        for entry in entries {
            for sub in entry.name_value.split('\n') {
                let sub = sub.trim().to_lowercase();
                if !sub.is_empty()
                    && !sub.contains('*')
                    && sub.ends_with(&format!(".{domain}"))
                    && validate_target(&sub).is_ok()
                {
                    subdomains.insert(sub);
                }
            }
        }

        let mut subdomains: Vec<_> = subdomains.into_iter().collect();
        subdomains.sort_unstable();
        subdomains.truncate(MAX_SUBDOMAIN_FINDINGS);

        for sub in subdomains {
            let finding = Finding {
                id: Uuid::new_v4(),
                scan_id,
                plugin_name: self.name().to_string(),
                finding_type: "subdomain".to_string(),
                data: serde_json::json!({ "subdomain": sub }),
                severity: FindingSeverity::Info,
                created_at: OffsetDateTime::now_utc(),
            };

            if out_chan.send(finding).await.is_err() {
                break; // Receiver dropped
            }
        }

        Ok(())
    }
}
