use crate::sqlx::{Error, FromRow, Row, postgres::PgRow};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: Uuid,
    pub event_type: String,
    pub outcome: String,
    pub scan_id: Option<Uuid>,
    pub actor_id: String,
    pub request_id: String,
    pub occurred_at: DateTime<Utc>,
}

impl<'row> FromRow<'row, PgRow> for AuditEvent {
    fn from_row(row: &'row PgRow) -> Result<Self, Error> {
        Ok(Self {
            id: row.try_get("id")?,
            event_type: row.try_get("event_type")?,
            outcome: row.try_get("outcome")?,
            scan_id: row.try_get("scan_id")?,
            actor_id: row.try_get("actor_id")?,
            request_id: row.try_get("request_id")?,
            occurred_at: row.try_get("occurred_at")?,
        })
    }
}
