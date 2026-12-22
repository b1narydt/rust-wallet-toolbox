//! BeefParty verification helper functions.
//!
//! Standalone functions that verify and merge txid-only transactions in BEEF data.
//! Port of the TS `verifyReturnedTxidOnly*` methods from Wallet.ts and
//! `getKnownTxids` helper.

use std::io::Cursor;

use bsv::transaction::beef::Beef;
use bsv::transaction::beef_party::BeefParty;
use bsv::wallet::error::WalletError;

/// Verify and resolve txid-only entries in a BEEF.
///
/// If `return_txid_only` is true, returns the beef unchanged (txid-only entries
/// are permitted). Otherwise, iterates over txid-only entries and attempts to
/// merge the full transaction data from `wallet_beef`. Errors if any txid-only
/// entries remain unresolved.
///
/// # Arguments
///
/// * `beef` - The BEEF to verify and potentially modify.
/// * `wallet_beef` - The wallet's BeefParty containing known full transactions.
/// * `return_txid_only` - If true, skip verification (txid-only is acceptable).
/// * `known_txids` - Optional list of txids the recipient already knows about
///   (these are allowed to remain txid-only).
pub fn verify_returned_txid_only(
    beef: &mut Beef,
    wallet_beef: &BeefParty,
    return_txid_only: bool,
    known_txids: Option<&[String]>,
) -> Result<(), WalletError> {
    if return_txid_only {
        return Ok(());
    }

    // Collect txid-only entries that need resolving
    let txid_only: Vec<String> = beef
        .txs
        .iter()
        .filter(|btx| btx.is_txid_only())
        .map(|btx| btx.txid.clone())
        .collect();

    for txid in &txid_only {
        // Skip txids the recipient already knows about
        if let Some(known) = known_txids {
            if known.contains(txid) {
                continue;
            }
        }

        // Try to find the full transaction in the wallet's beef and merge
        // ONLY that transaction's entry (TS `beef.mergeBeefTx(btx)`), with
        // its bump when it has one. Merging the whole party beef here — the
        // previous behavior — leaked every transaction the wallet's
        // BeefParty had ever accumulated into the returned BEEF.
        if let Some(full_btx) = wallet_beef.beef.find_txid(txid) {
            if let Some(ref full_tx) = full_btx.tx {
                let merged_bump_index = match full_btx.bump_index {
                    Some(bi) => {
                        let bump = wallet_beef.beef.bumps.get(bi).ok_or_else(|| {
                            WalletError::Internal(format!(
                                "wallet beef entry {txid} names bump {bi} which does not exist"
                            ))
                        })?;
                        Some(beef.merge_bump(bump).map_err(|e| {
                            WalletError::Internal(format!(
                                "unable to merge bump for txid {txid} into beef: {e}"
                            ))
                        })?)
                    }
                    None => None,
                };
                let mut raw = Vec::new();
                full_tx.to_binary(&mut raw).map_err(|e| {
                    WalletError::Internal(format!("unable to serialize txid {txid}: {e}"))
                })?;
                beef.merge_raw_tx(&raw, merged_bump_index).map_err(|e| {
                    WalletError::Internal(format!("unable to merge txid {txid} into beef: {e}"))
                })?;
                continue;
            }
        }

        return Err(WalletError::Internal(format!(
            "unable to merge txid {txid} into beef"
        )));
    }

    // Final check: ensure no unresolved txid-only entries remain
    for btx in &beef.txs {
        if btx.is_txid_only() {
            // Allow known txids to remain txid-only
            if let Some(known) = known_txids {
                if known.contains(&btx.txid) {
                    continue;
                }
            }
            return Err(WalletError::Internal(format!(
                "remaining txidOnly {} is not known",
                btx.txid
            )));
        }
    }

    Ok(())
}

/// Verify and resolve txid-only entries in an Atomic BEEF (binary format).
///
/// Parses the Atomic BEEF bytes, runs `verify_returned_txid_only`, and
/// re-serializes as Atomic BEEF.
///
/// # Arguments
///
/// * `beef_bytes` - Raw Atomic BEEF binary data.
/// * `wallet_beef` - The wallet's BeefParty.
/// * `return_txid_only` - If true, return input unchanged.
/// * `known_txids` - Optional known txids for the recipient.
pub fn verify_returned_txid_only_atomic_beef(
    beef_bytes: &[u8],
    wallet_beef: &BeefParty,
    return_txid_only: bool,
    known_txids: Option<&[String]>,
) -> Result<Vec<u8>, WalletError> {
    if return_txid_only {
        return Ok(beef_bytes.to_vec());
    }

    let mut cursor = Cursor::new(beef_bytes);
    let mut beef = Beef::from_binary(&mut cursor)
        .map_err(|e| WalletError::Internal(format!("failed to parse AtomicBEEF: {e}")))?;

    let atomic_txid = beef
        .atomic_txid
        .clone()
        .ok_or_else(|| WalletError::Internal("AtomicBEEF missing atomic txid".to_string()))?;

    verify_returned_txid_only(&mut beef, wallet_beef, return_txid_only, known_txids)?;

    beef.to_binary_atomic(&atomic_txid)
        .map_err(|e| WalletError::Internal(format!("failed to serialize AtomicBEEF: {e}")))
}

/// Verify and resolve txid-only entries in a BEEF (binary format).
///
/// Parses the BEEF bytes, runs `verify_returned_txid_only`, and
/// re-serializes as BEEF.
///
/// # Arguments
///
/// * `beef_bytes` - Raw BEEF binary data.
/// * `wallet_beef` - The wallet's BeefParty.
/// * `return_txid_only` - If true, return input unchanged.
pub fn verify_returned_txid_only_beef(
    beef_bytes: &[u8],
    wallet_beef: &BeefParty,
    return_txid_only: bool,
) -> Result<Vec<u8>, WalletError> {
    if return_txid_only {
        return Ok(beef_bytes.to_vec());
    }

    let mut cursor = Cursor::new(beef_bytes);
    let mut beef = Beef::from_binary(&mut cursor)
        .map_err(|e| WalletError::Internal(format!("failed to parse BEEF: {e}")))?;

    verify_returned_txid_only(&mut beef, wallet_beef, return_txid_only, None)?;

    let mut output = Vec::new();
    beef.to_binary(&mut output)
        .map_err(|e| WalletError::Internal(format!("failed to serialize BEEF: {e}")))?;
    Ok(output)
}

/// Get known txids from a BeefParty, optionally merging in additional txids.
///
/// Port of the TS `Wallet.getKnownTxids()`. Merges any `new_known_txids`
/// into the beef as txid-only entries, then returns all valid (non-txid-only)
/// txids from the beef.
///
/// # Arguments
///
/// * `beef` - The wallet's BeefParty to query.
/// * `new_known_txids` - Optional additional txids to add as txid-only.
pub fn get_known_txids(beef: &mut BeefParty, new_known_txids: Option<&[String]>) -> Vec<String> {
    if let Some(txids) = new_known_txids {
        for txid in txids {
            beef.beef.merge_txid_only(txid);
        }
    }
    // `sort_txs().valid` is the reference's answer, not an approximation of
    // it: proven transactions, those chaining back to one, and the input-less
    // txid-only entries the caller declared (TS `partitionTxs` marks all three
    // valid). It also excludes the `notValid` partition — full entries whose
    // input chain is broken — which the previous hand-rolled filter had no way
    // to see, so this wallet could advertise a txid it could not actually
    // vouch for.
    beef.beef.sort_txs().valid
}

/// Serialize a `Beef` as an AtomicBEEF targeting `txid`, converting any
/// ancestor transaction listed in `known_txids` (other than the subject `txid`
/// itself) into a txid-only entry first.
///
/// Mirrors TS `Beef.makeTxidOnly` / `trimKnownTxids` before `toBinaryAtomic`.
/// The broadcast path must continue to use the full, untrimmed BEEF; only the
/// client-returned AtomicBEEF omits ancestors the caller already knows.
pub fn serialize_result_beef(
    beef: &Beef,
    txid: &str,
    known_txids: &[String],
) -> Result<Vec<u8>, WalletError> {
    if known_txids.is_empty() {
        return beef
            .to_binary_atomic(txid)
            .map_err(|e| WalletError::Internal(format!("failed to serialize AtomicBEEF: {e}")));
    }

    let mut result_beef = beef.clone();
    for known in known_txids {
        if known != txid {
            result_beef.make_txid_only(known);
        }
    }

    result_beef
        .to_binary_atomic(txid)
        .map_err(|e| WalletError::Internal(format!("failed to serialize AtomicBEEF: {e}")))
}

/// Default maximum number of transactions retained in `Wallet`'s in-memory `BeefParty` cache (F-03).
pub const DEFAULT_BEEF_CACHE_MAX_TXS: usize = 256;

/// Default maximum approximate byte budget (8 MiB) for `Wallet`'s in-memory `BeefParty` cache (F-03).
pub const DEFAULT_BEEF_CACHE_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Bounded LRU/byte-budget wrapper around [`BeefParty`] preventing unbounded
/// monotonic heap growth in long-lived wallets (F-03, F-12).
pub(crate) struct BoundedBeefParty {
    pub(crate) party: BeefParty,
    user_party: String,
    tx_order: std::collections::VecDeque<(String, u64)>,
    tx_sizes: std::collections::HashMap<String, (usize, u64)>,
    next_gen: u64,
    total_tx_bytes: usize,
    max_txs: usize,
    max_bytes: usize,
}

impl BoundedBeefParty {
    pub(crate) fn new(user_party: String) -> Self {
        Self::with_limits(
            user_party,
            DEFAULT_BEEF_CACHE_MAX_TXS,
            DEFAULT_BEEF_CACHE_MAX_BYTES,
        )
    }

    pub(crate) fn with_limits(user_party: String, max_txs: usize, max_bytes: usize) -> Self {
        let party = BeefParty::new([user_party.clone()]);
        Self {
            party,
            user_party,
            tx_order: std::collections::VecDeque::new(),
            tx_sizes: std::collections::HashMap::new(),
            next_gen: 0,
            total_tx_bytes: 0,
            max_txs,
            max_bytes,
        }
    }

    /// Serialized Bitcoin VarInt byte length.
    #[inline]
    fn varint_len(n: usize) -> usize {
        if n < 0xfd {
            1
        } else if n <= 0xffff {
            3
        } else if n <= 0xffff_ffff {
            5
        } else {
            9
        }
    }

    /// Zero-allocation serialized byte length of a parsed Bitcoin script.
    #[inline]
    fn script_serialized_len(script: &bsv::script::script::Script) -> usize {
        script
            .chunks()
            .iter()
            .fold(0usize, |acc, chunk| acc.saturating_add(chunk.len()))
    }

    /// Zero-allocation O(inputs + outputs) exact serialized byte length of a
    /// [`bsv::transaction::transaction::Transaction`], avoiding heap allocation
    /// and full wire serialization on every BEEF merge.
    fn estimate_tx_serialized_bytes(tx: &bsv::transaction::transaction::Transaction) -> usize {
        // version (4) + lock_time (4) + varint(inputs.len) + varint(outputs.len)
        let mut total = 8usize
            .saturating_add(Self::varint_len(tx.inputs.len()))
            .saturating_add(Self::varint_len(tx.outputs.len()));

        for input in &tx.inputs {
            let script_len = input
                .unlocking_script
                .as_ref()
                .map_or(0, |s| Self::script_serialized_len(s));
            // prev_txid (32) + vout (4) + sequence (4) + varint(script_len) + script
            total = total
                .saturating_add(40)
                .saturating_add(Self::varint_len(script_len))
                .saturating_add(script_len);
        }

        for output in &tx.outputs {
            let script_len = Self::script_serialized_len(&output.locking_script);
            // satoshis (8) + varint(script_len) + script
            total = total
                .saturating_add(8)
                .saturating_add(Self::varint_len(script_len))
                .saturating_add(script_len);
        }

        total
    }

    /// Estimate the in-memory footprint of a single `BeefTx` without allocating.
    fn estimate_btx_bytes(btx: &bsv::transaction::beef_tx::BeefTx) -> usize {
        let tx_bytes = btx
            .tx
            .as_ref()
            .map_or(0, Self::estimate_tx_serialized_bytes);
        btx.txid.len().saturating_add(tx_bytes).saturating_add(64)
    }

    /// Estimate approximate bytes retained by BUMP merkle paths.
    fn estimate_bumps_bytes(&self) -> usize {
        self.party
            .beef
            .bumps
            .iter()
            .map(|b| {
                let leaf_count: usize = b.path.iter().map(Vec::len).sum();
                leaf_count.saturating_mul(48).saturating_add(64)
            })
            .sum()
    }

    /// Approximate total in-memory bytes held by this bounded BEEF cache.
    #[cfg(test)]
    pub(crate) fn approx_bytes(&self) -> usize {
        self.total_tx_bytes
            .saturating_add(self.estimate_bumps_bytes())
    }

    /// Merge an incoming [`Beef`] into the inner [`BeefParty`] and update
    /// tracking metadata (call [`Self::evict_to_budget`] once the current
    /// action's verification finishes).
    pub(crate) fn merge_beef(
        &mut self,
        incoming: &Beef,
    ) -> Result<(), bsv::transaction::error::TransactionError> {
        let incoming_txids: Vec<String> = incoming.txs.iter().map(|t| t.txid.clone()).collect();
        self.party.beef.merge_beef(incoming)?;
        for txid in incoming_txids {
            if let Some(btx) = self.party.beef.find_txid(&txid) {
                let sz = Self::estimate_btx_bytes(btx);
                self.record_txid(&txid, sz);
            }
        }
        Ok(())
    }

    /// Synchronize tracking metadata after direct mutation of `self.party`
    /// (such as `get_known_txids` adding txid-only entries), then enforce budget.
    pub(crate) fn sync_and_evict(&mut self) {
        let missing: Vec<(String, usize)> = self
            .party
            .beef
            .txs
            .iter()
            .filter(|btx| !self.tx_sizes.contains_key(&btx.txid))
            .map(|btx| (btx.txid.clone(), Self::estimate_btx_bytes(btx)))
            .collect();
        for (txid, sz) in missing {
            self.record_txid(&txid, sz);
        }
        self.evict_to_budget();
    }

    /// Record or bump a txid in O(1) using a monotonic generation counter so
    /// stale entries in `tx_order` are lazily skipped on eviction.
    fn record_txid(&mut self, txid: &str, size: usize) {
        self.next_gen = self.next_gen.wrapping_add(1);
        let generation = self.next_gen;
        if let Some((prev, _)) = self.tx_sizes.insert(txid.to_string(), (size, generation)) {
            self.total_tx_bytes = self
                .total_tx_bytes
                .saturating_sub(prev)
                .saturating_add(size);
        } else {
            self.total_tx_bytes = self.total_tx_bytes.saturating_add(size);
        }
        self.tx_order.push_back((txid.to_string(), generation));
        if self.tx_order.len() > self.tx_sizes.len().saturating_mul(2).saturating_add(64) {
            self.tx_order
                .retain(|(k, g)| self.tx_sizes.get(k).is_some_and(|(_, cur)| *cur == *g));
            crate::utility::maybe_shrink_deque(&mut self.tx_order);
        }
    }

    /// Evict oldest transactions until both `max_txs` and `max_bytes` budgets
    /// are satisfied, compact unreferenced BUMPs, and hysteretically shrink
    /// backing allocations (F-03, F-12).
    ///
    /// Compacts unreferenced BUMPs first when BUMP bytes push the cache over
    /// budget, and batches evicted txids into a single O(N) `retain()` pass.
    pub(crate) fn evict_to_budget(&mut self) {
        let mut bumps_bytes = self.estimate_bumps_bytes();
        if self.total_tx_bytes.saturating_add(bumps_bytes) > self.max_bytes && bumps_bytes > 0 {
            self.compact_bumps();
            bumps_bytes = self.estimate_bumps_bytes();
        }

        let mut remaining_txs = self.party.beef.txs.len();
        let mut evicted_any = false;

        // If BUMPs dominate the byte budget, evict in small rounds and compact
        // BUMPs between rounds so dropping a single BUMP-owning tx frees its
        // BUMP immediately instead of wiping unrelated transactions.
        loop {
            let need_evict = remaining_txs > self.max_txs
                || self.total_tx_bytes.saturating_add(bumps_bytes) > self.max_bytes;
            if !need_evict {
                break;
            }

            let mut evicted: Vec<String> = Vec::new();
            let bump_dominated = self.total_tx_bytes <= self.max_bytes && bumps_bytes > 0;
            while remaining_txs > self.max_txs
                || self.total_tx_bytes.saturating_add(bumps_bytes) > self.max_bytes
            {
                let Some((oldest, generation)) = self.tx_order.pop_front() else {
                    break;
                };
                match self.tx_sizes.get(&oldest) {
                    Some(&(_, cur_gen)) if cur_gen == generation => {
                        if let Some((sz, _)) = self.tx_sizes.remove(&oldest) {
                            self.total_tx_bytes = self.total_tx_bytes.saturating_sub(sz);
                            remaining_txs = remaining_txs.saturating_sub(1);
                        }
                        evicted.push(oldest);
                        if bump_dominated && evicted.len() >= 16 {
                            break;
                        }
                    }
                    _ => continue,
                }
            }

            if evicted.is_empty() {
                break;
            }
            evicted_any = true;
            if evicted.len() == 1 {
                let target = evicted[0].as_str();
                self.party.beef.txs.retain(|btx| btx.txid != target);
            } else {
                let evicted_set: std::collections::HashSet<&str> =
                    evicted.iter().map(String::as_str).collect();
                self.party
                    .beef
                    .txs
                    .retain(|btx| !evicted_set.contains(btx.txid.as_str()));
            }
            remaining_txs = self.party.beef.txs.len();
            self.compact_bumps();
            bumps_bytes = self.estimate_bumps_bytes();
        }

        // Defensive fallback if `beef.txs` ever drifted from `tx_order`.
        if self.tx_order.is_empty()
            && !self.party.beef.txs.is_empty()
            && (self.party.beef.txs.len() > self.max_txs
                || self.total_tx_bytes.saturating_add(bumps_bytes) > self.max_bytes)
        {
            let total = self.party.beef.txs.len();
            let mut drop_count = 0usize;
            while total - drop_count > self.max_txs
                || (drop_count < total
                    && self.total_tx_bytes.saturating_add(bumps_bytes) > self.max_bytes)
            {
                let txid = &self.party.beef.txs[drop_count].txid;
                if let Some((sz, _)) = self.tx_sizes.remove(txid) {
                    self.total_tx_bytes = self.total_tx_bytes.saturating_sub(sz);
                }
                drop_count += 1;
            }
            if drop_count > 0 {
                self.party.beef.txs.drain(..drop_count);
                self.compact_bumps();
                evicted_any = true;
            }
        }

        if evicted_any {
            crate::utility::maybe_shrink_vec(&mut self.party.beef.txs);
            crate::utility::maybe_shrink_vec(&mut self.party.beef.bumps);
            crate::utility::maybe_shrink_deque(&mut self.tx_order);
            crate::utility::maybe_shrink_map(&mut self.tx_sizes);
        }
    }

    /// Drop any BUMP merkle paths no longer referenced by remaining `BeefTx`s
    /// and remap `bump_index` values in place.
    fn compact_bumps(&mut self) {
        if self.party.beef.bumps.is_empty() {
            return;
        }
        let mut referenced = vec![false; self.party.beef.bumps.len()];
        for btx in &self.party.beef.txs {
            if let Some(bi) = btx.bump_index {
                if bi < referenced.len() {
                    referenced[bi] = true;
                }
            }
        }
        if referenced.iter().all(|&used| used) {
            return;
        }
        let mut index_remap = vec![None; referenced.len()];
        let mut new_bumps = Vec::new();
        for (old_idx, bump) in self.party.beef.bumps.drain(..).enumerate() {
            if referenced[old_idx] {
                let new_idx = new_bumps.len();
                index_remap[old_idx] = Some(new_idx);
                new_bumps.push(bump);
            }
        }
        self.party.beef.bumps = new_bumps;
        for btx in &mut self.party.beef.txs {
            if let Some(old_bi) = btx.bump_index {
                btx.bump_index = index_remap.get(old_bi).copied().flatten();
            }
        }
    }

    /// Reset all cached transactions and release backing buffers (on `Wallet::destroy`).
    pub(crate) fn reset(&mut self) {
        self.party = BeefParty::new([self.user_party.clone()]);
        self.tx_order.clear();
        self.tx_order.shrink_to(0);
        self.tx_sizes.clear();
        self.tx_sizes.shrink_to(0);
        self.next_gen = 0;
        self.total_tx_bytes = 0;
    }

    #[cfg(test)]
    pub(crate) fn set_limits(&mut self, max_txs: usize, max_bytes: usize) {
        self.max_txs = max_txs;
        self.max_bytes = max_bytes;
        self.evict_to_budget();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv::script::locking_script::LockingScript;
    use bsv::transaction::beef::BEEF_V2;
    use bsv::transaction::transaction::Transaction;
    use bsv::transaction::transaction_output::TransactionOutput;

    fn simple_tx(sats: u64) -> Transaction {
        let mut tx = Transaction::new();
        tx.add_output(TransactionOutput {
            satoshis: Some(sats),
            locking_script: LockingScript::from_binary(&[0x51]),
            change: false,
        })
        .expect("test output has a value");
        tx
    }

    fn party_with(txs: &[&Transaction]) -> BeefParty {
        let mut party = BeefParty::new(["test"]);
        for tx in txs {
            let mut raw = Vec::new();
            tx.to_binary(&mut raw).unwrap();
            party.beef.merge_raw_tx(&raw, None).unwrap();
        }
        party
    }

    /// Resolving a txid-only entry merges ONLY that transaction from the
    /// wallet's BeefParty — never the party's whole accumulated beef.
    #[test]
    fn resolves_txid_only_without_leaking_the_party_beef() {
        let wanted = simple_tx(100);
        let unrelated = simple_tx(200);
        let wanted_txid = wanted.id().unwrap();
        let unrelated_txid = unrelated.id().unwrap();
        let party = party_with(&[&wanted, &unrelated]);

        let mut beef = Beef::new(BEEF_V2);
        beef.txs.push(bsv::transaction::beef_tx::BeefTx::from_txid(
            wanted_txid.clone(),
        ));

        verify_returned_txid_only(&mut beef, &party, false, None).expect("resolves");

        let resolved = beef.find_txid(&wanted_txid).expect("wanted present");
        assert!(!resolved.is_txid_only(), "wanted resolved to a full tx");
        assert!(
            beef.find_txid(&unrelated_txid).is_none(),
            "unrelated party transaction must NOT leak into the returned BEEF"
        );
    }

    /// A txid-only entry the party cannot resolve still errors, naming it.
    #[test]
    fn unresolvable_txid_only_errors() {
        let party = party_with(&[]);
        let missing = "ab".repeat(32);
        let mut beef = Beef::new(BEEF_V2);
        beef.txs.push(bsv::transaction::beef_tx::BeefTx::from_txid(
            missing.clone(),
        ));

        let err = verify_returned_txid_only(&mut beef, &party, false, None)
            .expect_err("must not accept an unresolvable txid-only entry");
        assert!(err.to_string().contains(&missing));
    }

    /// TS parity (partitionTxs): a caller-declared, input-less txid-only
    /// entry is in the reference's `valid` set and IS advertised — dropping
    /// it silently un-declared the caller's knownTxids and defeated trimming.
    #[test]
    fn get_known_txids_advertises_caller_declared_txid_only_entries() {
        let full = simple_tx(300);
        let full_txid = full.id().unwrap();
        let mut party = party_with(&[&full]);
        let claimed = "cd".repeat(32);

        let known = get_known_txids(&mut party, Some(std::slice::from_ref(&claimed)));

        assert!(known.contains(&full_txid), "full tx txid is known");
        assert!(
            known.contains(&claimed),
            "a caller-declared input-less txid-only entry is in TS's `valid` \
             set and must be advertised — dropping it un-declares knownTxids"
        );
    }

    #[test]
    fn bounded_beef_party_plateaus_under_1000_txs_and_compacts_bumps() {
        use bsv::transaction::merkle_path::{MerklePath, MerklePathLeaf};

        let mut bounded = BoundedBeefParty::new("user test".to_string());
        bounded.set_limits(32, 64 * 1024);

        // Insert 1,000 distinct transactions with synthetic BUMPs.
        let mut all_txids = Vec::with_capacity(1000);
        for i in 0..1000u64 {
            let tx = simple_tx(1000 + i);
            let txid = tx.id().unwrap();
            let mut raw = Vec::new();
            tx.to_binary(&mut raw).unwrap();

            let mut beef = Beef::new(BEEF_V2);
            let leaf = MerklePathLeaf {
                offset: 0,
                hash: Some(txid.clone()),
                txid: true,
                duplicate: false,
            };
            let bump = MerklePath::new(100 + i as u32, vec![vec![leaf]]).expect("merkle path");
            let bump_idx = beef.bumps.len();
            beef.bumps.push(bump);
            beef.merge_raw_tx(&raw, Some(bump_idx)).unwrap();

            bounded.merge_beef(&beef).unwrap();
            bounded.evict_to_budget();
            all_txids.push(txid);

            assert!(
                bounded.party.beef.txs.len() <= 32,
                "tx count exceeded cap at step {i}"
            );
            assert!(
                bounded.approx_bytes() <= 64 * 1024,
                "byte budget exceeded at step {i}"
            );
            assert!(
                bounded.party.beef.bumps.len() <= 32,
                "orphaned BUMPs were not compacted at step {i}"
            );
        }

        // Oldest transactions must have been evicted; newest must be retained.
        assert!(bounded.party.beef.find_txid(&all_txids[0]).is_none());
        assert!(bounded.party.beef.find_txid(&all_txids[999]).is_some());

        // Reset releases all entries and shrinks backing buffers.
        bounded.reset();
        assert!(bounded.party.beef.txs.is_empty());
        assert!(bounded.party.beef.bumps.is_empty());
        assert_eq!(bounded.total_tx_bytes, 0);
        assert_eq!(bounded.tx_order.capacity(), 0);
        assert_eq!(bounded.tx_sizes.capacity(), 0);
    }

    #[test]
    fn estimate_tx_serialized_bytes_matches_to_binary() {
        use bsv::script::unlocking_script::UnlockingScript;
        use bsv::transaction::transaction_input::TransactionInput;

        let mut tx = Transaction::new();
        tx.add_input(TransactionInput {
            source_transaction: None,
            source_txid: Some("aa".repeat(32)),
            source_output_index: 0,
            unlocking_script: Some(UnlockingScript::from_binary(&[0x51; 107])),
            sequence: 0xffff_ffff,
        })
        .expect("input 1");
        tx.add_input(TransactionInput {
            source_transaction: None,
            source_txid: Some("bb".repeat(32)),
            source_output_index: 1,
            unlocking_script: None,
            sequence: 0xffff_fffe,
        })
        .expect("input 2");
        tx.add_output(TransactionOutput {
            satoshis: Some(5000),
            locking_script: LockingScript::from_binary(&[0x76, 0xa9, 0x14, 0x00, 0x88, 0xac]),
            change: false,
        })
        .expect("output 1");
        // Large locking script (> 0xfd bytes) to exercise 3-byte varint length prefix.
        let mut large_script = vec![0x6a, 0x4d, 0x2c, 0x01]; // OP_RETURN OP_PUSHDATA2 300
        large_script.extend(std::iter::repeat_n(0x42u8, 300));
        tx.add_output(TransactionOutput {
            satoshis: Some(0),
            locking_script: LockingScript::from_binary(&large_script),
            change: false,
        })
        .expect("output 2");

        let mut raw = Vec::new();
        tx.to_binary(&mut raw).expect("serialize tx");
        assert_eq!(
            BoundedBeefParty::estimate_tx_serialized_bytes(&tx),
            raw.len(),
            "zero-alloc estimate must match serialized wire length"
        );
    }

    #[test]
    fn bounded_beef_party_bulk_eviction_batches_single_pass() {
        let mut bounded = BoundedBeefParty::with_limits("user test".to_string(), 1000, 1024 * 1024);
        let mut txids = Vec::with_capacity(100);
        for i in 0..100u64 {
            let tx = simple_tx(5000 + i);
            let txid = tx.id().unwrap();
            let mut raw = Vec::new();
            tx.to_binary(&mut raw).unwrap();
            let mut beef = Beef::new(BEEF_V2);
            beef.merge_raw_tx(&raw, None).unwrap();
            bounded.merge_beef(&beef).unwrap();
            txids.push(txid);
        }
        assert_eq!(bounded.party.beef.txs.len(), 100);

        // Shrink budget to 10 in one shot so 90 entries are evicted via the batched HashSet path.
        bounded.set_limits(10, 1024 * 1024);
        assert_eq!(bounded.party.beef.txs.len(), 10);
        assert_eq!(bounded.tx_order.len(), 10);
        assert_eq!(bounded.tx_sizes.len(), 10);
        for old in &txids[..90] {
            assert!(bounded.party.beef.find_txid(old).is_none());
        }
        for recent in &txids[90..] {
            assert!(bounded.party.beef.find_txid(recent).is_some());
        }
    }

    #[test]
    fn bounded_beef_party_o1_lru_promotes_hot_tx_and_compacts_stale_entries() {
        let mut bounded = BoundedBeefParty::with_limits("user test".to_string(), 3, 1024 * 1024);
        let mut txs = Vec::new();
        for i in 0..4u64 {
            let tx = simple_tx(9000 + i);
            let txid = tx.id().unwrap();
            let mut raw = Vec::new();
            tx.to_binary(&mut raw).unwrap();
            txs.push((txid, raw));
        }

        // Insert tx 0, 1, 2 (at cap=3).
        for (_, raw) in &txs[..3] {
            let mut beef = Beef::new(BEEF_V2);
            beef.merge_raw_tx(raw, None).unwrap();
            bounded.merge_beef(&beef).unwrap();
        }
        // Repeatedly re-touch tx 0 so it becomes hottest and triggers stale-entry compaction.
        for _ in 0..100 {
            let mut beef = Beef::new(BEEF_V2);
            beef.merge_raw_tx(&txs[0].1, None).unwrap();
            bounded.merge_beef(&beef).unwrap();
        }
        assert!(
            bounded.tx_order.len() <= bounded.tx_sizes.len() * 2 + 64,
            "stale LRU generations must be compacted"
        );

        // Inserting tx 3 and evicting must evict tx 1 (oldest untouched), NOT hot tx 0.
        let mut beef = Beef::new(BEEF_V2);
        beef.merge_raw_tx(&txs[3].1, None).unwrap();
        bounded.merge_beef(&beef).unwrap();
        bounded.evict_to_budget();

        assert_eq!(bounded.party.beef.txs.len(), 3);
        assert!(bounded.party.beef.find_txid(&txs[0].0).is_some());
        assert!(bounded.party.beef.find_txid(&txs[1].0).is_none());
        assert!(bounded.party.beef.find_txid(&txs[2].0).is_some());
        assert!(bounded.party.beef.find_txid(&txs[3].0).is_some());
    }
}
