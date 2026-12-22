//! Utility functions for the BSV wallet toolbox.
//!
//! Contains BRC-29 script template, transaction size estimation,
//! and commission key offset derivation.

/// Deterministic entropy override for conformance vector recording/replay.
pub mod conformance_entropy;
/// Hardened HTTP client builder and streaming capped response readers.
pub mod http;
/// Commission key offset derivation via EC point math.
pub mod offset_key;
/// BRC-29 authenticated P2PKH script template using Type-42 derivation.
pub mod script_template_brc29;
/// Transaction binary size estimation for fee calculation.
pub mod tx_size;

/// Derive an offset public key for a commission output.
pub use offset_key::generate_key_offset;
/// Generate a random key offset for commission outputs.
pub use offset_key::offset_pub_key;
/// Returns the BRC-29 Protocol struct.
pub use script_template_brc29::brc29_protocol;
/// BRC-29 script template for authenticated P2PKH payments.
pub use script_template_brc29::ScriptTemplateBRC29;
/// BRC-29 protocol identifier tuple (security_level, name).
pub use script_template_brc29::BRC29_PROTOCOL_ID;
/// Estimated byte length of a BRC-29 unlock script.
pub use script_template_brc29::BRC29_UNLOCK_LENGTH;
/// Estimated byte length of a serialized transaction input.
pub use tx_size::transaction_input_size;
/// Estimated byte length of a serialized transaction output.
pub use tx_size::transaction_output_size;
/// Compute total serialized transaction size.
pub use tx_size::transaction_size;
/// Byte size of a Bitcoin VarUint encoding.
pub use tx_size::var_uint_size;

/// Minimum retained capacity floor for hysteretic container compaction.
const MIN_SHRINK_CAP: usize = 16;

/// Hysteretically shrink a `HashMap` when capacity exceeds `4 * MIN_SHRINK_CAP`
/// and length has fallen below 25% of capacity.
#[inline]
pub(crate) fn maybe_shrink_map<K, V, S>(map: &mut std::collections::HashMap<K, V, S>)
where
    K: Eq + std::hash::Hash,
    S: std::hash::BuildHasher,
{
    if map.capacity() > MIN_SHRINK_CAP * 4 && map.len().saturating_mul(4) < map.capacity() {
        map.shrink_to(map.len().max(MIN_SHRINK_CAP));
    }
}

/// Hysteretically shrink a `Vec` when capacity exceeds `4 * MIN_SHRINK_CAP`
/// and length has fallen below 25% of capacity.
#[inline]
pub(crate) fn maybe_shrink_vec<T>(vec: &mut Vec<T>) {
    if vec.capacity() > MIN_SHRINK_CAP * 4 && vec.len().saturating_mul(4) < vec.capacity() {
        vec.shrink_to(vec.len().max(MIN_SHRINK_CAP));
    }
}

/// Hysteretically shrink a `VecDeque` when capacity exceeds `4 * MIN_SHRINK_CAP`
/// and length has fallen below 25% of capacity.
#[inline]
pub(crate) fn maybe_shrink_deque<T>(deque: &mut std::collections::VecDeque<T>) {
    if deque.capacity() > MIN_SHRINK_CAP * 4 && deque.len().saturating_mul(4) < deque.capacity() {
        deque.shrink_to(deque.len().max(MIN_SHRINK_CAP));
    }
}
