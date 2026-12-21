use crate::models::{Finding, FindingSeverity, Scan};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Csv,
    Sarif,
}

impl ExportFormat {
    pub fn parse(raw: Option<&str>) -> Result<Self, &'static str> {
        match raw.map(str::trim).filter(|value| !value.is_empty()) {
            None => Ok(Self::Json),
            Some(value) if value.eq_ignore_ascii_case("json") => Ok(Self::Json),
            Some(value) if value.eq_ignore_ascii_case("csv") => Ok(Self::Csv),
            Some(value) if value.eq_ignore_ascii_case("sarif") => Ok(Self::Sarif),
            Some(_) => Err("Unsupported export format. Use json, csv, or sarif."),
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::Json => "application/json; charset=utf-8",
            Self::Csv => "text/csv; charset=utf-8",
            Self::Sarif => "application/sarif+json; charset=utf-8",
        }
    }

    pub fn file_extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Sarif => "sarif.json",
        }
    }
}

pub fn render_export(
    format: ExportFormat,
    scan: &Scan,
    findings: &[Finding],
    truncated: bool,
) -> anyhow::Result<Vec<u8>> {
    match format {
        ExportFormat::Json => {
            let report = build_json_report(scan, findings, truncated);
            Ok(serde_json::to_vec_pretty(&report)?)
        }
        ExportFormat::Csv => Ok(build_csv_report(scan, findings).into_bytes()),
        ExportFormat::Sarif => {
            let report = build_sarif_report(scan, findings, truncated);
            Ok(serde_json::to_vec_pretty(&report)?)
        }
    }
}

fn format_rfc3339(ts: OffsetDateTime) -> String {
    ts.to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .expect("UTC timestamp always formats as RFC 3339")
}

fn severity_str(severity: &FindingSeverity) -> &'static str {
    match severity {
        FindingSeverity::Critical => "critical",
        FindingSeverity::High => "high",
        FindingSeverity::Medium => "medium",
        FindingSeverity::Low => "low",
        FindingSeverity::Info => "info",
    }
}

fn sarif_level(severity: &FindingSeverity) -> &'static str {
    match severity {
        FindingSeverity::Critical | FindingSeverity::High => "error",
        FindingSeverity::Medium => "warning",
        FindingSeverity::Low | FindingSeverity::Info => "note",
    }
}

fn summarize_finding(finding: &Finding) -> String {
    let data = &finding.data;
    match finding.finding_type.as_str() {
        "subdomain" => data
            .get("subdomain")
            .and_then(Value::as_str)
            .map(|sub| format!("Subdomain discovered: {sub}"))
            .unwrap_or_else(|| "Subdomain discovered".to_string()),
        "social_profile" => {
            let platform = data
                .get("platform")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let url = data
                .get("profile_url")
                .and_then(Value::as_str)
                .unwrap_or("");
            if url.is_empty() {
                format!("Profile found on {platform}")
            } else {
                format!("Profile found on {platform}: {url}")
            }
        }
        "http_response" => {
            let url = data.get("url").and_then(Value::as_str).unwrap_or("");
            let status = data
                .get("status")
                .and_then(Value::as_u64)
                .map(|s| s.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            format!("HTTP {status} from {url}")
        }
        "open_ports" => {
            let ports: Vec<String> = data
                .get("open_ports")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_u64)
                        .map(|p| p.to_string())
                        .collect()
                })
                .unwrap_or_default();
            format!("Open ports: {}", ports.join(", "))
        }
        "data_breach" => {
            let count = data
                .get("breaches")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            format!("Email appeared in {count} breach(es)")
        }
        "security_headers_audit" => {
            let score = data.get("score").and_then(Value::as_str).unwrap_or("n/a");
            let missing = data
                .get("missing_headers")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            format!("Security headers score {score} ({missing} missing)")
        }
        "robots_txt_analysis" => {
            let rules = data.get("total_rules").and_then(Value::as_u64).unwrap_or(0);
            let interesting = data
                .get("interesting_paths")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            format!("robots.txt: {rules} disallow rule(s), {interesting} interesting path(s)")
        }
        "tech_stack" => {
            let techs: Vec<&str> = data
                .get("technologies")
                .and_then(Value::as_array)
                .map(|items| items.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            format!("Detected technologies: {}", techs.join(", "))
        }
        "exposed_files" => {
            let paths: Vec<&str> = data
                .get("exposed_paths")
                .and_then(Value::as_array)
                .map(|items| items.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            format!("Exposed paths: {}", paths.join(", "))
        }
        _ => format!("{}: {}", finding.plugin_name, finding.finding_type),
    }
}

fn build_json_report(scan: &Scan, findings: &[Finding], truncated: bool) -> Value {
    let mut critical = 0usize;
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut low = 0usize;
    let mut info = 0usize;

    for finding in findings {
        match finding.severity {
            FindingSeverity::Critical => critical += 1,
            FindingSeverity::High => high += 1,
            FindingSeverity::Medium => medium += 1,
            FindingSeverity::Low => low += 1,
            FindingSeverity::Info => info += 1,
        }
    }

    json!({
        "schema_version": 1,
        "exported_at": format_rfc3339(OffsetDateTime::now_utc()),
        "truncated": truncated,
        "scan": scan,
        "summary": {
            "total": findings.len(),
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "info": info,
        },
        "findings": findings,
    })
}

/// Escape an RFC 4180 CSV field and neutralize spreadsheet formula injection.
fn csv_cell(raw: &str) -> String {
    let neutralized = if is_formula_trigger(raw) {
        format!("'{raw}")
    } else {
        raw.to_string()
    };

    if neutralized.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

fn is_formula_trigger(value: &str) -> bool {
    let trimmed = value.trim_start_matches([' ', '\t', '\r', '\n']);
    value.starts_with(['=', '+', '-', '@', '\t', '\r']) || trimmed.starts_with(['=', '+', '-', '@'])
}

fn build_csv_report(scan: &Scan, findings: &[Finding]) -> String {
    let mut out = String::from(
        "scan_id,target,scan_status,finding_id,created_at,severity,plugin_name,finding_type,summary,data_json\r\n",
    );
    let scan_id = scan.id.to_string();
    let scan_status = serde_json::to_value(&scan.status)
        .ok()
        .and_then(|value| value.as_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "unknown".to_string());

    for finding in findings {
        let finding_id = finding.id.to_string();
        let created_at = format_rfc3339(finding.created_at);
        let summary = summarize_finding(finding);
        let data_json = serde_json::to_string(&finding.data).unwrap_or_else(|_| "{}".to_string());

        let cells = [
            csv_cell(&scan_id),
            csv_cell(&scan.target),
            csv_cell(&scan_status),
            csv_cell(&finding_id),
            csv_cell(&created_at),
            csv_cell(severity_str(&finding.severity)),
            csv_cell(&finding.plugin_name),
            csv_cell(&finding.finding_type),
            csv_cell(&summary),
            csv_cell(&data_json),
        ];
        out.push_str(&cells.join(","));
        out.push_str("\r\n");
    }

    out
}

fn build_sarif_report(scan: &Scan, findings: &[Finding], truncated: bool) -> Value {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::with_capacity(findings.len());

    for finding in findings {
        let rule_id = format!("{}/{}", finding.plugin_name, finding.finding_type);
        let level = sarif_level(&finding.severity);
        rules_map.entry(rule_id.clone()).or_insert_with(|| {
            json!({
                "id": rule_id,
                "name": finding.finding_type,
                "shortDescription": {
                    "text": format!("{} ({})", finding.finding_type, finding.plugin_name)
                },
                "defaultConfiguration": {
                    "level": level
                }
            })
        });

        let artifact_uri = finding
            .data
            .get("url")
            .or_else(|| finding.data.get("profile_url"))
            .and_then(Value::as_str)
            .unwrap_or(&scan.target);

        results.push(json!({
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": summarize_finding(finding)
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": artifact_uri
                        }
                    }
                }
            ],
            "properties": {
                "finding_id": finding.id,
                "scan_id": finding.scan_id,
                "plugin_name": finding.plugin_name,
                "finding_type": finding.finding_type,
                "severity": severity_str(&finding.severity),
                "created_at": format_rfc3339(finding.created_at),
                "data": finding.data
            }
        }));
    }

    let rules: Vec<Value> = rules_map.into_values().collect();
    let exported_at = format_rfc3339(OffsetDateTime::now_utc());

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Autorecon Agent",
                        "version": env!("CARGO_PKG_VERSION"),
                        "rules": rules
                    }
                },
                "results": results,
                "properties": {
                    "scan_id": scan.id,
                    "target": scan.target,
                    "status": scan.status,
                    "created_at": format_rfc3339(scan.created_at),
                    "completed_at": scan.completed_at.map(format_rfc3339),
                    "exported_at": exported_at,
                    "truncated": truncated
                }
            }
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ScanStatus;
    use uuid::Uuid;

    fn sample_scan_and_findings() -> (Scan, Vec<Finding>) {
        let now = OffsetDateTime::parse("2026-12-21T12:00:00Z", &Rfc3339).unwrap();
        let scan_id = Uuid::parse_str("8f45daf3-03a4-4ac4-ac4a-a720399df892").unwrap();
        let scan = Scan {
            id: scan_id,
            target: "example.com".to_string(),
            status: ScanStatus::Completed,
            created_at: now,
            completed_at: Some(now),
        };
        let findings = vec![
            Finding {
                id: Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
                scan_id,
                plugin_name: "sensitive_files_fuzzer".to_string(),
                finding_type: "exposed_files".to_string(),
                data: json!({ "target": "example.com", "exposed_paths": ["/.env"] }),
                severity: FindingSeverity::High,
                created_at: now,
            },
            Finding {
                id: Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap(),
                scan_id,
                plugin_name: "http_probe".to_string(),
                finding_type: "http_response".to_string(),
                data: json!({ "url": "https://example.com", "status": 200, "title": "=CMD|' /C calc'!A0" }),
                severity: FindingSeverity::Info,
                created_at: now,
            },
        ];
        (scan, findings)
    }

    #[test]
    fn export_format_parses_supported_values_only() {
        assert_eq!(ExportFormat::parse(None).unwrap(), ExportFormat::Json);
        assert_eq!(
            ExportFormat::parse(Some("JSON")).unwrap(),
            ExportFormat::Json
        );
        assert_eq!(ExportFormat::parse(Some("csv")).unwrap(), ExportFormat::Csv);
        assert_eq!(
            ExportFormat::parse(Some("sarif")).unwrap(),
            ExportFormat::Sarif
        );
        assert!(ExportFormat::parse(Some("xml")).is_err());
    }

    #[test]
    fn csv_neutralizes_formula_injection_and_escapes_rfc4180() {
        assert_eq!(csv_cell("=SUM(A1:A2)"), "'=SUM(A1:A2)");
        assert_eq!(csv_cell("+1+1"), "'+1+1");
        assert_eq!(csv_cell("-2+3"), "'-2+3");
        assert_eq!(csv_cell("@cmd"), "'@cmd");
        assert_eq!(
            csv_cell("  =HYPERLINK(\"x\")"),
            "\"'  =HYPERLINK(\"\"x\"\")\""
        );
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("plain"), "plain");
    }

    #[test]
    fn json_csv_and_sarif_exports_produce_valid_output() {
        let (scan, findings) = sample_scan_and_findings();

        let json_bytes = render_export(ExportFormat::Json, &scan, &findings, false).unwrap();
        let json_val: Value = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(json_val["schema_version"], 1);
        assert_eq!(json_val["summary"]["total"], 2);
        assert_eq!(json_val["summary"]["high"], 1);
        assert_eq!(json_val["summary"]["info"], 1);
        assert_eq!(json_val["findings"].as_array().unwrap().len(), 2);

        let csv_bytes = render_export(ExportFormat::Csv, &scan, &findings, false).unwrap();
        let csv_text = String::from_utf8(csv_bytes).unwrap();
        let lines: Vec<&str> = csv_text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("scan_id,target,scan_status,"));
        assert!(lines[1].contains("sensitive_files_fuzzer"));

        let sarif_bytes = render_export(ExportFormat::Sarif, &scan, &findings, true).unwrap();
        let sarif_val: Value = serde_json::from_slice(&sarif_bytes).unwrap();
        assert_eq!(sarif_val["version"], "2.1.0");
        let run = &sarif_val["runs"][0];
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 2);
        assert_eq!(run["results"].as_array().unwrap().len(), 2);
        assert_eq!(run["results"][0]["level"], "error");
        assert_eq!(run["results"][1]["level"], "note");
        assert_eq!(run["properties"]["truncated"], true);
    }
}
