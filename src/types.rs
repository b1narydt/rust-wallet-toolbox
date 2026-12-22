//! Shared types used across wallet toolbox subsystems.
//!
//! Contains small enum and struct types that are referenced by multiple modules.
//! Kept minimal -- only types needed by status.rs and table structs.

use serde::{Deserialize, Serialize};
use strum::{Display, EnumString};

/// The BSV network chain type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Display, EnumString)]
#[serde(rename_all = "camelCase")]
#[strum(serialize_all = "camelCase")]
pub enum Chain {
    /// BSV mainnet
    Main,
    /// BSV testnet
    Test,
    /// BSV Scaling Test Network
    Stn,
    /// BSV Teranode Test Network
    Ttn,
    /// BSV Teranode Scaling Test Network
    Tstn,
    /// Local regression test network
    Regtest,
    /// In-memory mock chain
    Mock,
}

/// Indicates who provides the storage backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Display, EnumString)]
#[serde(rename_all = "camelCase")]
#[strum(serialize_all = "camelCase")]
pub enum StorageProvidedBy {
    /// Storage is provided by the service
    Storage,
    /// Storage is provided by the caller
    You,
    /// Both the caller and storage contributed (e.g., user specifies inputs, storage allocates change)
    #[serde(rename = "you-and-storage")]
    #[strum(serialize = "you-and-storage")]
    YouAndStorage,
}

#[cfg(any(feature = "sqlite", feature = "mysql", feature = "postgres"))]
impl_sqlx_string_enum!(Chain);
#[cfg(any(feature = "sqlite", feature = "mysql", feature = "postgres"))]
impl_sqlx_string_enum!(StorageProvidedBy);

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_chain_all_seven_variants_roundtrip() {
        let cases = [
            (Chain::Main, "main"),
            (Chain::Test, "test"),
            (Chain::Stn, "stn"),
            (Chain::Ttn, "ttn"),
            (Chain::Tstn, "tstn"),
            (Chain::Regtest, "regtest"),
            (Chain::Mock, "mock"),
        ];

        for (variant, expected) in cases {
            assert_eq!(variant.to_string(), expected);
            assert_eq!(Chain::from_str(expected).unwrap(), variant);
            let json = serde_json::to_string(&variant).unwrap();
            assert_eq!(json, format!("\"{}\"", expected));
            let parsed: Chain = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, variant);
        }
    }
}
