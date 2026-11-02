use crate::sqlx::{Error, FromRow, Row, postgres::PgRow};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scan {
    pub id: Uuid,
    pub target: String,
    pub status: ScanStatus,
    pub created_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub id: Uuid,
    pub target: String,
    pub status: ScanStatus,
    pub created_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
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
