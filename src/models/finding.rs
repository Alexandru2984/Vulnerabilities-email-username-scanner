use crate::sqlx::{Error, FromRow, Row, postgres::PgRow};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: Uuid,
    pub scan_id: Uuid,
    pub plugin_name: String,
    pub finding_type: String,
    pub data: serde_json::Value,
    pub severity: FindingSeverity,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum FindingSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl<'row> FromRow<'row, PgRow> for Finding {
    fn from_row(row: &'row PgRow) -> Result<Self, Error> {
        let raw_severity: String = row.try_get("severity")?;
        let severity = match raw_severity.as_str() {
            "info" => FindingSeverity::Info,
            "low" => FindingSeverity::Low,
            "medium" => FindingSeverity::Medium,
            "high" => FindingSeverity::High,
            "critical" => FindingSeverity::Critical,
            _ => return Err(invalid_enum_value("finding severity", &raw_severity)),
        };

        Ok(Self {
            id: row.try_get("id")?,
            scan_id: row.try_get("scan_id")?,
            plugin_name: row.try_get("plugin_name")?,
            finding_type: row.try_get("finding_type")?,
            data: row.try_get("data")?,
            severity,
            created_at: row.try_get("created_at")?,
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
