use crate::sqlx::{Error, FromRow, Row, postgres::PgRow};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scan {
    pub id: Uuid,
    pub target: String,
    pub status: ScanStatus,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub id: Uuid,
    pub target: String,
    pub status: ScanStatus,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed_at: Option<OffsetDateTime>,
    pub finding_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ScanStatus {
    Running,
    Completed,
    Partial,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PluginRunStatus {
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginProgress {
    pub name: String,
    pub status: PluginRunStatus,
    pub findings_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanProgress {
    pub total_plugins: usize,
    pub finished_plugins: usize,
    pub completed_plugins: usize,
    pub running_plugins: usize,
    pub failed_plugins: usize,
    pub percent: u8,
    pub elapsed_seconds: u64,
    pub plugins: Vec<PluginProgress>,
}

impl<'row> FromRow<'row, PgRow> for Scan {
    fn from_row(row: &'row PgRow) -> Result<Self, Error> {
        let raw_status: String = row.try_get("status")?;
        let status = match raw_status.as_str() {
            "running" => ScanStatus::Running,
            "completed" => ScanStatus::Completed,
            "partial" => ScanStatus::Partial,
            "failed" => ScanStatus::Failed,
            "cancelled" => ScanStatus::Cancelled,
            _ => return Err(invalid_enum_value("scan status", &raw_status)),
        };

        Ok(Self {
            id: row.try_get("id")?,
            target: row.try_get("target")?,
            status,
            created_at: row.try_get("created_at")?,
            completed_at: row.try_get("completed_at")?,
        })
    }
}

impl<'row> FromRow<'row, PgRow> for ScanSummary {
    fn from_row(row: &'row PgRow) -> Result<Self, Error> {
        let scan = Scan::from_row(row)?;
        Ok(Self {
            id: scan.id,
            target: scan.target,
            status: scan.status,
            created_at: scan.created_at,
            completed_at: scan.completed_at,
            finding_count: row.try_get("finding_count")?,
        })
    }
}

fn invalid_enum_value(kind: &str, value: &str) -> Error {
    Error::Decode(
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown {kind} value '{value}'"),
        )
        .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::format_description::well_known::Rfc3339;

    #[test]
    fn scan_timestamps_serialize_as_rfc3339() {
        let created_at = OffsetDateTime::parse("2026-12-21T10:15:30.5Z", &Rfc3339).unwrap();
        let completed_at = OffsetDateTime::parse("2026-12-21T10:16:00Z", &Rfc3339).unwrap();
        let scan = Scan {
            id: Uuid::new_v4(),
            target: "example.com".to_string(),
            status: ScanStatus::Completed,
            created_at,
            completed_at: Some(completed_at),
        };

        let value = serde_json::to_value(&scan).unwrap();
        assert_eq!(value["created_at"], "2026-12-21T10:15:30.5Z");
        assert_eq!(value["completed_at"], "2026-12-21T10:16:00Z");

        let roundtrip: Scan = serde_json::from_value(value).unwrap();
        assert_eq!(roundtrip.created_at, created_at);
        assert_eq!(roundtrip.completed_at, Some(completed_at));
    }
}
