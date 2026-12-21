use super::{Plugin, TargetType};
use crate::models::{Finding, FindingSeverity};
use async_trait::async_trait;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::info;
use uuid::Uuid;

pub struct PortScannerPlugin;

#[async_trait]
impl Plugin for PortScannerPlugin {
    fn name(&self) -> &'static str {
        "port_scanner"
    }

    fn supports_target(&self, target_type: TargetType) -> bool {
        matches!(target_type, TargetType::Domain | TargetType::Email)
    }

    async fn run(
        &self,
        scan_id: Uuid,
        target: &str,
        resolved_ip: Option<IpAddr>,
        target_type: TargetType,
        out_chan: mpsc::Sender<Finding>,
    ) -> anyhow::Result<()> {
        let domain = match target_type {
            TargetType::Domain => target.to_string(),
            TargetType::Email => target.split('@').next_back().unwrap_or(target).to_string(),
            TargetType::Username => return Ok(()),
        };

        // CRITICAL: Use the resolved IP directly to prevent DNS rebinding TOCTOU.
        // If no resolved IP is available, skip the scan rather than doing a new DNS lookup.
        let ip = match resolved_ip {
            Some(ip) => ip,
            None => {
                info!(plugin = "port_scanner", scan_id = %scan_id, "Skipping: no resolved IP available");
                return Ok(());
            }
        };

        info!(plugin = "port_scanner", scan_id = %scan_id, "Scanning common ports");

        let ports: Vec<u16> = vec![
            21, 22, 25, 53, 80, 110, 143, 443, 3306, 3389, 5432, 8080, 8443,
        ];
        let scan_timeout = Duration::from_millis(500);

        let mut open_ports = Vec::new();

        for port in ports {
            // Connect directly to the resolved IP — no DNS resolution happens here
            let addr = SocketAddr::new(ip, port);
            if let Ok(Ok(_)) = timeout(scan_timeout, TcpStream::connect(addr)).await {
                open_ports.push(port);
            }
        }

        if !open_ports.is_empty() {
            let finding = Finding {
                id: Uuid::new_v4(),
                scan_id,
                plugin_name: self.name().to_string(),
                finding_type: "open_ports".to_string(),
                data: serde_json::json!({
                    "target": domain,
                    "ip": ip.to_string(),
                    "open_ports": open_ports,
                }),
                severity: FindingSeverity::Info,
                created_at: OffsetDateTime::now_utc(),
            };
            let _ = out_chan.send(finding).await;
        }

        Ok(())
    }
}
