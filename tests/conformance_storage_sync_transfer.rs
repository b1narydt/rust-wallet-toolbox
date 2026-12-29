//! Negotiated wallet sync transfer v1 binary framing conformance runner
//! (`wallet/storage/sync-transfer.json` — 4 vectors).
//!
//! Consumes the vendored corpus embedded at compile time from
//! `conformance/vectors/wallet/storage/sync-transfer.json` (pinned via
//! `conformance/SOURCE` to `bsv-blockchain/ts-stack@7adb8746`).
//!
//! Reference dispatcher: `conformance/runner/ts/dispatchers/wallet-storage.ts`
//! (`dispatchSyncTransfer`, lines 555-568).

use serde::Deserialize;
use serde_json::Value;

use bsv_wallet_toolbox::storage::remoting::sync_transfer::{
    decode_sync_transfer, encode_sync_transfer, receive_sync_transfer, sync_transfer_digest,
    validate_sync_transfer_capabilities, validate_sync_transfer_manifest, SyncTransferCapabilities,
    SyncTransferManifest, SyncTransferPart, SyncTransferValue, SYNC_TRANSFER_MAX_BYTES,
    SYNC_TRANSFER_PART_BYTES,
};

const SYNC_TRANSFER: &str =
    include_str!("../conformance/vectors/wallet/storage/sync-transfer.json");

#[derive(Deserialize)]
struct VectorFile {
    id: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    id: String,
    input: Input,
    expected: Value,
}

#[derive(Deserialize)]
struct Input {
    #[serde(default)]
    value: Option<Value>,
    #[serde(default)]
    hex: Option<String>,
}

fn load() -> VectorFile {
    let f: VectorFile = serde_json::from_str(SYNC_TRANSFER).expect("sync-transfer JSON must parse");
    assert_eq!(f.id, "wallet.storage.sync-transfer");
    f
}

#[test]
fn corpus_shape() {
    let f = load();
    assert_eq!(f.vectors.len(), 4);
}

#[tokio::test]
async fn sync_transfer_conformance() {
    let f = load();
    let mut executed = 0usize;

    for v in &f.vectors {
        executed += 1;

        if let Some(expected_error) = v.expected.get("error").and_then(Value::as_str) {
            let raw_hex = v
                .input
                .hex
                .as_deref()
                .unwrap_or_else(|| panic!("{}: error vector missing input.hex", v.id));
            let frame = hex::decode(raw_hex).expect("valid input hex");
            let err = decode_sync_transfer(&frame)
                .expect_err(&format!("{}: expected decode failure, got Ok", v.id));
            let msg = err.to_string();
            assert!(
                msg.contains(expected_error),
                "{}: expected error containing {expected_error:?}, got {msg:?}",
                v.id
            );
            continue;
        }

        let input_value = v
            .input
            .value
            .as_ref()
            .unwrap_or_else(|| panic!("{}: frame vector missing input.value", v.id));
        let want_hex = v.expected["hex"]
            .as_str()
            .unwrap_or_else(|| panic!("{}: missing expected.hex", v.id));
        let want_digest = v.expected["digest"]
            .as_str()
            .unwrap_or_else(|| panic!("{}: missing expected.digest", v.id));

        let parsed = SyncTransferValue::from_binary_json(input_value)
            .unwrap_or_else(|e| panic!("{}: from_binary_json failed: {e}", v.id));
        let frame = encode_sync_transfer(&parsed)
            .unwrap_or_else(|e| panic!("{}: encode_sync_transfer failed: {e}", v.id));
        let got_hex = hex::encode(&frame);
        let got_digest = sync_transfer_digest(&frame);

        assert_eq!(got_hex, want_hex, "{}: encoded frame hex mismatch", v.id);
        assert_eq!(got_digest, want_digest, "{}: SHA-256 digest mismatch", v.id);

        let decoded = decode_sync_transfer(&frame)
            .unwrap_or_else(|e| panic!("{}: decode_sync_transfer failed: {e}", v.id));
        assert_eq!(
            decoded, parsed,
            "{}: round-trip decoded value mismatch",
            v.id
        );
        assert_eq!(
            decoded.to_binary_json(),
            *input_value,
            "{}: round-trip binary JSON mismatch",
            v.id
        );

        // Also exercise negotiated manifest / chunked receive path on the valid frame.
        let caps = SyncTransferCapabilities {
            version: 1,
            max_bytes: SYNC_TRANSFER_MAX_BYTES,
            part_bytes: SYNC_TRANSFER_PART_BYTES,
            inline_bytes: None,
        };
        validate_sync_transfer_capabilities(&caps).expect("valid v1 capabilities");
        let manifest = SyncTransferManifest {
            transfer_id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
            digest: got_digest,
            total_bytes: frame.len(),
            part_bytes: caps.part_bytes,
            expires_at: 9_999_999_999_999,
        };
        validate_sync_transfer_manifest(&manifest, &caps, 1_000).expect("valid manifest");
        let frame_clone = frame.clone();
        let part_bytes = manifest.part_bytes;
        let received = receive_sync_transfer(&manifest, move |offset| {
            let slice = frame_clone[offset..frame_clone.len().min(offset + part_bytes)].to_vec();
            async move {
                Ok(SyncTransferPart {
                    offset,
                    bytes: slice,
                })
            }
        })
        .await
        .expect("receive_sync_transfer succeeds");
        assert_eq!(received, parsed);
    }

    assert_eq!(executed, 4, "every sync-transfer vector must execute");
}
