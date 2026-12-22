//! Remote storage client module.
//!
//! Provides `StorageClient<W>`, a JSON-RPC client that implements
//! `WalletStorageProvider` by forwarding all calls to a remote TS storage server.
//!
//! Also provides `WalletArc<W>`, a `Clone`-able `Arc` wrapper for any
//! `WalletInterface` implementor, enabling use of types like `ProtoWallet`
//! (which does not implement `Clone`) with `StorageClient`.

pub mod storage_client;
pub mod sync_transfer;
pub mod wallet_arc;

pub use storage_client::{
    normalize_storage_endpoint_url, parse_rpc_response, StorageClient, StorageClientOptions,
};
pub use sync_transfer::{
    decode_sync_transfer, encode_sync_transfer, receive_sync_transfer, sync_transfer_digest,
    validate_sync_transfer_capabilities, validate_sync_transfer_manifest, SyncTransferCapabilities,
    SyncTransferManifest, SyncTransferPart, SyncTransferValue, SYNC_TRANSFER_MAX_BYTES,
    SYNC_TRANSFER_PART_BYTES,
};
pub use wallet_arc::WalletArc;
