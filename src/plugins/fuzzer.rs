use super::{Plugin, TargetType};
use crate::core::{build_pinned_http_client, read_body_limited};
use crate::models::{Finding, FindingSeverity};
use async_trait::async_trait;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tracing::info;
use uuid::Uuid;

pub struct FuzzerPlugin;

/// Max body size for fuzzer responses (1 MB — sensitive files are small)
const FUZZER_MAX_BODY: usize = 1024 * 1024;

#[async_trait]
impl Plugin for FuzzerPlugin {
    fn name(&self) -> &'static str {
        "sensitive_files_fuzzer"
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

        info!(plugin = "fuzzer", scan_id = %scan_id, "Fuzzing sensitive file paths");

        let resolved_ip = resolved_ip
            .ok_or_else(|| anyhow::anyhow!("Missing SSRF-validated IP for file audit."))?;
        let client = build_pinned_http_client(&domain, resolved_ip, Duration::from_secs(5), true)?;

        // Common sensitive paths
        let paths = vec![
            "/.env",
            "/.git/config",
            "/.DS_Store",
            "/wp-config.php.bak",
            "/swagger-ui.html",
            "/phpinfo.php",
            "/.htaccess",
        ];

        let mut exposed_files = Vec::new();

        // The client's resolver is pinned to the already validated IP.
        let base_url = format!("http://{}", domain);

        for path in paths {
            let url = format!("{}{}", base_url, path);
            let request = client.get(&url);

            if let Ok(res) = request.send().await
                && res.status() == reqwest::StatusCode::OK
            {
                // Read body with size limit
                if let Ok(body) = read_body_limited(res, FUZZER_MAX_BODY).await {
                    // Avoid HTML homepages (soft 404s returning 200)
                    let is_html = body.to_lowercase().contains("<html");

                    if !is_html || path.contains("swagger") {
                        exposed_files.push(path.to_string());
                    }
                }
            }
        }

        if !exposed_files.is_empty() {
            let finding = Finding {
                id: Uuid::new_v4(),
                scan_id,
                plugin_name: self.name().to_string(),
                finding_type: "exposed_files".to_string(),
                data: serde_json::json!({
                    "target": domain,
                    "exposed_paths": exposed_files,
                }),
                severity: FindingSeverity::High,
                created_at: OffsetDateTime::now_utc(),
            };
            let _ = out_chan.send(finding).await;
        }

        Ok(())
    }
}
