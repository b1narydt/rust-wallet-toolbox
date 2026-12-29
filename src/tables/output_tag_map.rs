//! OutputTagMap table struct.
//!
//! Maps to TS `TableOutputTagMap` in `wallet-toolbox/src/storage/schema/tables/TableOutputTagMap.ts`.

use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// Maps output tags to outputs (many-to-many relationship).
///
/// Note: The TS table name is `output_tags_map` in the Knex migration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, FromRow)]
#[serde(rename_all = "camelCase")]
#[sqlx(rename_all = "camelCase")]
pub struct OutputTagMap {
    /// When this record was created.
    #[sqlx(rename = "created_at")]
    #[serde(
        rename = "created_at",
        alias = "createdAt",
        with = "crate::serde_datetime"
    )]
    pub created_at: NaiveDateTime,
    /// When this record was last updated.
    #[sqlx(rename = "updated_at")]
    #[serde(
        rename = "updated_at",
        alias = "updatedAt",
        with = "crate::serde_datetime"
    )]
    pub updated_at: NaiveDateTime,
    /// Tag foreign key.
    pub output_tag_id: i64,
    /// Output foreign key.
    pub output_id: i64,
    /// Soft-delete flag.
    #[serde(deserialize_with = "crate::serde_helpers::bool_from_int_or_bool")]
    pub is_deleted: bool,
}
