//! Narrow PostgreSQL-only SQLx facade.
//!
//! Depending on SQLx's all-database facade keeps optional MySQL cryptography in
//! Cargo.lock even when it is never compiled. Re-export only the APIs this
//! service uses from the exact-version core and PostgreSQL driver crates.

pub use sqlx_core::error::Error;
pub use sqlx_core::from_row::FromRow;
pub use sqlx_core::migrate;
pub use sqlx_core::query::query;
pub use sqlx_core::query_as::query_as;
pub use sqlx_core::query_scalar::query_scalar;
pub use sqlx_core::row::Row;
pub use sqlx_postgres::PgPool;

pub mod postgres {
    pub use sqlx_postgres::{PgPoolOptions, PgRow};
}
