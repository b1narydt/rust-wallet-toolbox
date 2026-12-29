//! In-memory storage backend for chaintracks.

use std::collections::{BTreeMap, HashMap};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use async_trait::async_trait;

use crate::chaintracks::{
    add_work, calculate_work, compute_block_hash, is_more_work, BaseBlockHeader, BlockHeader,
    ChaintracksStorage, ChaintracksStorageIngest, ChaintracksStorageQuery, HeightRange,
    InsertHeaderResult, LiveBlockHeader,
};
use crate::error::{WalletError, WalletResult};
use crate::types::Chain;

const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn is_lowercase_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Compact representation of an archived bulk header.
///
/// Canonical 80-byte Bitcoin block headers (with valid 64-char lowercase hex
/// hashes whose double-SHA256 matches `hash`) are stored inline as `[u8; 80]`
/// with zero heap allocations (~80 B vs ~320 B for `BlockHeader` with three
/// heap `String`s). Non-canonical synthetic test headers fall back to `Full`.
enum PackedBulkHeader {
    Raw80([u8; 80]),
    Full(Box<BlockHeader>),
}

impl PackedBulkHeader {
    fn from_block_header(header: BlockHeader) -> Self {
        if is_lowercase_hex64(&header.previous_hash)
            && is_lowercase_hex64(&header.merkle_root)
            && is_lowercase_hex64(&header.hash)
        {
            let base = BaseBlockHeader {
                version: header.version,
                previous_hash: header.previous_hash.clone(),
                merkle_root: header.merkle_root.clone(),
                time: header.time,
                bits: header.bits,
                nonce: header.nonce,
            };
            let raw = base.to_bytes();
            if compute_block_hash(&raw) == header.hash {
                return Self::Raw80(raw);
            }
        }
        Self::Full(Box::new(header))
    }

    fn to_block_header(&self, height: u32) -> BlockHeader {
        match self {
            Self::Raw80(raw) => {
                let base = BaseBlockHeader::from_bytes(raw);
                BlockHeader {
                    version: base.version,
                    previous_hash: base.previous_hash,
                    merkle_root: base.merkle_root,
                    time: base.time,
                    bits: base.bits,
                    nonce: base.nonce,
                    height,
                    hash: compute_block_hash(raw),
                }
            }
            Self::Full(h) => (**h).clone(),
        }
    }

    fn to_raw_80(&self) -> [u8; 80] {
        match self {
            Self::Raw80(raw) => *raw,
            Self::Full(h) => BaseBlockHeader {
                version: h.version,
                previous_hash: h.previous_hash.clone(),
                merkle_root: h.merkle_root.clone(),
                time: h.time,
                bits: h.bits,
                nonce: h.nonce,
            }
            .to_bytes(),
        }
    }

    fn matches_hash(&self, hash: &str, target_internal_digest: Option<&[u8; 32]>) -> bool {
        match self {
            Self::Raw80(raw) => {
                if let Some(target) = target_internal_digest {
                    use sha2::{Digest, Sha256};
                    let first = Sha256::digest(raw);
                    let second = Sha256::digest(first);
                    second.as_slice() == target.as_slice()
                } else {
                    false
                }
            }
            Self::Full(h) => h.hash == hash,
        }
    }
}

/// Collapse an ascending-sorted sequence of heights into inclusive contiguous
/// ranges. `heights` MUST be sorted ascending and de-duplicated (a `BTreeMap`
/// key iterator satisfies both).
pub(crate) fn contiguous_ranges(heights: impl Iterator<Item = u32>) -> Vec<HeightRange> {
    let mut ranges: Vec<HeightRange> = Vec::new();
    for h in heights {
        match ranges.last_mut() {
            Some(last) if h == last.high + 1 => last.high = h,
            _ => ranges.push(HeightRange::new(h, h)),
        }
    }
    ranges
}

/// Derive a uniformly distributed 64-bit lookup key from a block hash string.
///
/// Canonical Bitcoin block hashes are 64-char big-endian display hex whose
/// *leading* characters are mostly `'0'` (PoW target). The *trailing* 16 hex
/// chars correspond to the least-significant 64 bits of the double-SHA256
/// digest and are uniformly random. Non-hex synthetic test hashes fall back to
/// FNV-1a 64-bit.
fn bulk_hash_prefix_key(hash: &str) -> u64 {
    if hash.len() == 64 && hash.is_ascii() {
        if let Ok(v) = u64::from_str_radix(&hash[48..64], 16) {
            return v;
        }
    }
    let mut acc: u64 = 0xcbf29ce484222325;
    for &b in hash.as_bytes() {
        acc ^= u64::from(b);
        acc = acc.wrapping_mul(0x100000001b3);
    }
    acc
}

/// Inner state protected by a single `RwLock` to eliminate lock-ordering issues.
struct Inner {
    headers: HashMap<u64, LiveBlockHeader>,
    hash_to_id: HashMap<String, u64>,
    height_to_id: HashMap<u32, u64>,
    merkle_to_id: HashMap<String, u64>,
    next_id: u64,
    tip_id: Option<u64>,
    /// Archived (bulk) headers keyed by height. Confirmed, buried headers are
    /// migrated here out of the live window by `migrate_live_to_bulk` so old
    /// heights stay reachable while live storage stays bounded. Mirrors the TS
    /// `BulkFileDataManager`, minus the CDN file layout (a local-only store).
    bulk: BTreeMap<u32, PackedBulkHeader>,
    /// Compact O(1) lookup index mapping `bulk_hash_prefix_key(hash)` -> height.
    /// Rare 64-bit prefix collisions spill into `bulk_hash_overflow`. Every hit
    /// is verified against the full header hash via `PackedBulkHeader::matches_hash`.
    bulk_hash_prefix: HashMap<u64, u32>,
    bulk_hash_overflow: HashMap<u64, Vec<u32>>,
}

impl Inner {
    fn index_bulk_hash(&mut self, hash: &str, height: u32) {
        let key = bulk_hash_prefix_key(hash);
        match self.bulk_hash_prefix.entry(key) {
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(height);
            }
            std::collections::hash_map::Entry::Occupied(o) => {
                if *o.get() != height {
                    let overflow = self.bulk_hash_overflow.entry(key).or_default();
                    if !overflow.contains(&height) {
                        overflow.push(height);
                    }
                }
            }
        }
    }

    fn unindex_bulk_entry(&mut self, height: u32, old: &PackedBulkHeader) {
        let old_hash = match old {
            PackedBulkHeader::Raw80(raw) => compute_block_hash(raw),
            PackedBulkHeader::Full(h) => h.hash.clone(),
        };
        let key = bulk_hash_prefix_key(&old_hash);
        if self.bulk_hash_prefix.get(&key) == Some(&height) {
            if let Some(mut overflow) = self.bulk_hash_overflow.remove(&key) {
                if let Some(replacement) = overflow.pop() {
                    self.bulk_hash_prefix.insert(key, replacement);
                    if !overflow.is_empty() {
                        self.bulk_hash_overflow.insert(key, overflow);
                    }
                } else {
                    self.bulk_hash_prefix.remove(&key);
                }
            } else {
                self.bulk_hash_prefix.remove(&key);
            }
        } else if let Some(overflow) = self.bulk_hash_overflow.get_mut(&key) {
            overflow.retain(|&h| h != height);
            if overflow.is_empty() {
                self.bulk_hash_overflow.remove(&key);
            }
        }
    }
}

/// In-memory storage backend implementing the full `ChaintracksStorage` trait.
///
/// Uses a single `std::sync::RwLock` internally -- safe for use from async
/// contexts since HashMap operations are fast and never block for long.
/// The single-lock design eliminates lock-ordering deadlocks and TOCTOU races.
pub struct MemoryStorage {
    chain: Chain,
    live_height_threshold: u32,
    reorg_height_threshold: u32,
    inner: RwLock<Inner>,
}

impl MemoryStorage {
    /// Create a new `MemoryStorage` with default thresholds (2000/400).
    pub fn new(chain: Chain) -> Self {
        Self::with_thresholds(chain, 2000, 400)
    }

    /// Create a new `MemoryStorage` with custom thresholds.
    pub fn with_thresholds(chain: Chain, live_threshold: u32, reorg_threshold: u32) -> Self {
        Self {
            chain,
            live_height_threshold: live_threshold,
            reorg_height_threshold: reorg_threshold,
            inner: RwLock::new(Inner {
                headers: HashMap::new(),
                hash_to_id: HashMap::new(),
                height_to_id: HashMap::new(),
                merkle_to_id: HashMap::new(),
                next_id: 1,
                tip_id: None,
                bulk: BTreeMap::new(),
                bulk_hash_prefix: HashMap::new(),
                bulk_hash_overflow: HashMap::new(),
            }),
        }
    }

    fn read_inner(&self) -> WalletResult<RwLockReadGuard<'_, Inner>> {
        self.inner
            .read()
            .map_err(|_| WalletError::Internal("chaintracks memory storage lock poisoned".into()))
    }

    fn write_inner(&self) -> WalletResult<RwLockWriteGuard<'_, Inner>> {
        self.inner
            .write()
            .map_err(|_| WalletError::Internal("chaintracks memory storage lock poisoned".into()))
    }

    fn read_inner_lossy(&self) -> RwLockReadGuard<'_, Inner> {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    // ------------------------------------------------------------------
    // Public helpers (not part of trait)
    // ------------------------------------------------------------------

    /// Returns the number of live headers currently stored.
    pub fn header_count(&self) -> usize {
        self.read_inner_lossy().headers.len()
    }

    /// Returns the number of archived (bulk) headers currently stored.
    pub fn bulk_count(&self) -> usize {
        self.read_inner_lossy().bulk.len()
    }

    /// Returns all headers at the given height.
    pub fn get_headers_at_height(&self, height: u32) -> Vec<LiveBlockHeader> {
        let inner = self.read_inner_lossy();
        inner
            .headers
            .values()
            .filter(|h| h.height == height)
            .cloned()
            .collect()
    }

    /// Returns all active headers.
    pub fn get_active_headers(&self) -> Vec<LiveBlockHeader> {
        let inner = self.read_inner_lossy();
        inner
            .headers
            .values()
            .filter(|h| h.is_active)
            .cloned()
            .collect()
    }

    /// Returns all fork (inactive) headers.
    pub fn get_fork_headers(&self) -> Vec<LiveBlockHeader> {
        let inner = self.read_inner_lossy();
        inner
            .headers
            .values()
            .filter(|h| !h.is_active)
            .cloned()
            .collect()
    }

    /// Returns all headers whose `previous_hash` matches `parent_hash`.
    pub fn find_children(&self, parent_hash: &str) -> Vec<LiveBlockHeader> {
        let inner = self.read_inner_lossy();
        inner
            .headers
            .values()
            .filter(|h| h.previous_hash == parent_hash)
            .cloned()
            .collect()
    }

    /// Insert multiple headers in a batch.
    pub async fn insert_headers_batch(
        &self,
        headers: Vec<LiveBlockHeader>,
    ) -> WalletResult<Vec<InsertHeaderResult>> {
        let mut results = Vec::with_capacity(headers.len());
        for h in headers {
            results.push(self.insert_header(h).await?);
        }
        Ok(results)
    }

    // ------------------------------------------------------------------
    // Private helpers
    // ------------------------------------------------------------------

    /// Handle a reorg: deactivate the old chain branch and activate the new one.
    ///
    /// Operates on the already-locked `Inner` to avoid re-acquiring the lock.
    fn handle_reorg(
        &self,
        inner: &mut Inner,
        old_tip_id: u64,
        new_tip_id: u64,
    ) -> (u32, Vec<BlockHeader>) {
        // Find common ancestor
        let ancestor = Self::find_common_ancestor_sync(
            self.reorg_height_threshold,
            &inner.headers,
            &inner.hash_to_id,
            old_tip_id,
            new_tip_id,
        );

        let ancestor_hash = match &ancestor {
            Some(a) => a.hash.clone(),
            None => return (0, Vec::new()),
        };

        let mut deactivated = Vec::new();

        // Deactivate old chain: walk from old_tip back to ancestor
        let mut current_id = Some(old_tip_id);
        while let Some(cid) = current_id {
            let header = match inner.headers.get(&cid) {
                Some(h) => h.clone(),
                None => break,
            };
            if header.hash == ancestor_hash {
                break;
            }
            // Deactivate
            if let Some(h) = inner.headers.get_mut(&cid) {
                h.is_active = false;
                inner.height_to_id.remove(&h.height);
                inner.merkle_to_id.remove(&h.merkle_root);
                deactivated.push(BlockHeader::from(h.clone()));
            }
            // Walk back
            current_id = inner.headers.get(&cid).and_then(|h| {
                h.previous_header_id
                    .filter(|&pid| inner.headers.contains_key(&pid))
            });
        }

        let depth = deactivated.len() as u32;

        // Activate new chain: walk from new_tip back to ancestor
        let mut current_id = Some(new_tip_id);
        while let Some(cid) = current_id {
            let header = match inner.headers.get(&cid) {
                Some(h) => h.clone(),
                None => break,
            };
            if header.hash == ancestor_hash {
                break;
            }
            // Activate
            if let Some(h) = inner.headers.get_mut(&cid) {
                h.is_active = true;
                inner.height_to_id.insert(h.height, cid);
                inner.merkle_to_id.insert(h.merkle_root.clone(), cid);
            }
            // Walk back
            current_id = inner.headers.get(&cid).and_then(|h| {
                h.previous_header_id
                    .filter(|&pid| inner.headers.contains_key(&pid))
            });
        }

        (depth, deactivated)
    }

    /// Synchronous common ancestor finding. Walks back from both tips until hashes match.
    fn find_common_ancestor_sync(
        reorg_height_threshold: u32,
        headers: &HashMap<u64, LiveBlockHeader>,
        hash_to_id: &HashMap<String, u64>,
        id1: u64,
        id2: u64,
    ) -> Option<LiveBlockHeader> {
        let h1 = headers.get(&id1)?;
        let h2 = headers.get(&id2)?;

        let mut cur1 = h1.clone();
        let mut cur2 = h2.clone();

        // Bring both to the same height
        while cur1.height > cur2.height {
            let prev_id = match cur1.previous_header_id {
                Some(pid) => pid,
                None => {
                    // Try hash lookup
                    match hash_to_id.get(&cur1.previous_hash) {
                        Some(&pid) => pid,
                        None => return None,
                    }
                }
            };
            cur1 = headers.get(&prev_id)?.clone();
        }
        while cur2.height > cur1.height {
            let prev_id = match cur2.previous_header_id {
                Some(pid) => pid,
                None => match hash_to_id.get(&cur2.previous_hash) {
                    Some(&pid) => pid,
                    None => return None,
                },
            };
            cur2 = headers.get(&prev_id)?.clone();
        }

        // Walk back in parallel until hashes match
        let max_steps = reorg_height_threshold;
        for _ in 0..max_steps {
            if cur1.hash == cur2.hash {
                return Some(cur1);
            }
            let prev1_id = match cur1.previous_header_id {
                Some(pid) => pid,
                None => match hash_to_id.get(&cur1.previous_hash) {
                    Some(&pid) => pid,
                    None => return None,
                },
            };
            let prev2_id = match cur2.previous_header_id {
                Some(pid) => pid,
                None => match hash_to_id.get(&cur2.previous_hash) {
                    Some(&pid) => pid,
                    None => return None,
                },
            };
            cur1 = {
                let h = headers.get(&prev1_id)?;
                h.clone()
            };
            cur2 = {
                let h = headers.get(&prev2_id)?;
                h.clone()
            };
        }

        if cur1.hash == cur2.hash {
            Some(cur1)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// ChaintracksStorageQuery
// ---------------------------------------------------------------------------

#[async_trait]
impl ChaintracksStorageQuery for MemoryStorage {
    fn chain(&self) -> Chain {
        self.chain.clone()
    }

    fn live_height_threshold(&self) -> u32 {
        self.live_height_threshold
    }

    fn reorg_height_threshold(&self) -> u32 {
        self.reorg_height_threshold
    }

    async fn find_chain_tip_header(&self) -> WalletResult<Option<LiveBlockHeader>> {
        let inner = self.read_inner()?;
        match inner.tip_id {
            Some(id) => Ok(inner.headers.get(&id).cloned()),
            None => Ok(None),
        }
    }

    async fn find_chain_tip_hash(&self) -> WalletResult<Option<String>> {
        let tip = self.find_chain_tip_header().await?;
        Ok(tip.map(|h| h.hash))
    }

    async fn find_header_for_height(&self, height: u32) -> WalletResult<Option<BlockHeader>> {
        let inner = self.read_inner()?;
        // Live (active) window first, then fall back to archived bulk storage so
        // heights migrated out of the live window remain reachable and still
        // validate. Matches TS `findHeaderForHeightOrUndefined`.
        match inner.height_to_id.get(&height) {
            Some(&id) => Ok(inner.headers.get(&id).cloned().map(BlockHeader::from)),
            None => Ok(inner.bulk.get(&height).map(|p| p.to_block_header(height))),
        }
    }

    async fn find_live_header_for_block_hash(
        &self,
        hash: &str,
    ) -> WalletResult<Option<LiveBlockHeader>> {
        let inner = self.read_inner()?;
        match inner.hash_to_id.get(hash) {
            Some(&id) => Ok(inner.headers.get(&id).cloned()),
            None => Ok(None),
        }
    }

    async fn find_header_for_block_hash(&self, hash: &str) -> WalletResult<Option<BlockHeader>> {
        let inner = self.read_inner()?;
        if let Some(&id) = inner.hash_to_id.get(hash) {
            if let Some(live) = inner.headers.get(&id) {
                return Ok(Some(BlockHeader::from(live.clone())));
            }
        }
        let key = bulk_hash_prefix_key(hash);
        let primary = inner.bulk_hash_prefix.get(&key).copied();
        let overflow = inner.bulk_hash_overflow.get(&key);
        if primary.is_none() && overflow.is_none() {
            return Ok(None);
        }

        let target_internal_digest: Option<[u8; 32]> = if hash.len() == 64 {
            hex::decode(hash).ok().and_then(|mut bytes| {
                if bytes.len() == 32 {
                    bytes.reverse();
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&bytes);
                    Some(arr)
                } else {
                    None
                }
            })
        } else {
            None
        };

        if let Some(height) = primary {
            if let Some(p) = inner.bulk.get(&height) {
                if p.matches_hash(hash, target_internal_digest.as_ref()) {
                    return Ok(Some(p.to_block_header(height)));
                }
            }
        }
        if let Some(heights) = overflow {
            for &height in heights {
                if let Some(p) = inner.bulk.get(&height) {
                    if p.matches_hash(hash, target_internal_digest.as_ref()) {
                        return Ok(Some(p.to_block_header(height)));
                    }
                }
            }
        }
        Ok(None)
    }

    async fn find_live_header_for_merkle_root(
        &self,
        merkle_root: &str,
    ) -> WalletResult<Option<LiveBlockHeader>> {
        let inner = self.read_inner()?;
        match inner.merkle_to_id.get(merkle_root) {
            Some(&id) => Ok(inner.headers.get(&id).cloned()),
            None => Ok(None),
        }
    }

    async fn get_headers_bytes(&self, height: u32, count: u32) -> WalletResult<Vec<u8>> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let inner = self.read_inner()?;
        let max_bulk = inner.bulk.keys().next_back().copied();
        let max_live = inner.height_to_id.keys().copied().max();
        let Some(max_stored) = max_bulk.into_iter().chain(max_live).max() else {
            return Ok(Vec::new());
        };
        let end = (u64::from(height) + u64::from(count)).min(u64::from(max_stored) + 1);
        if u64::from(height) >= end {
            return Ok(Vec::new());
        }
        let bounded_count = (end - u64::from(height)) as usize;
        let max_possible = inner.headers.len().saturating_add(inner.bulk.len());
        let mut result = Vec::with_capacity(bounded_count.min(max_possible).saturating_mul(80));

        for h_u64 in u64::from(height)..end {
            let h = h_u64 as u32;
            // Live (active) window first, then archived bulk storage, so ranges
            // spanning the live/bulk boundary serialize contiguously.
            let raw = if let Some(&id) = inner.height_to_id.get(&h) {
                inner.headers.get(&id).map(|header| {
                    BaseBlockHeader {
                        version: header.version,
                        previous_hash: header.previous_hash.clone(),
                        merkle_root: header.merkle_root.clone(),
                        time: header.time,
                        bits: header.bits,
                        nonce: header.nonce,
                    }
                    .to_bytes()
                })
            } else {
                inner.bulk.get(&h).map(PackedBulkHeader::to_raw_80)
            };
            if let Some(raw) = raw {
                result.extend_from_slice(&raw);
            }
        }

        Ok(result)
    }

    async fn get_live_headers(&self) -> WalletResult<Vec<LiveBlockHeader>> {
        let inner = self.read_inner()?;
        let mut all: Vec<LiveBlockHeader> = inner.headers.values().cloned().collect();
        all.sort_by_key(|b| std::cmp::Reverse(b.height));
        Ok(all)
    }

    async fn get_available_height_ranges(&self) -> WalletResult<Vec<HeightRange>> {
        // Contiguous height ranges covered by archived bulk storage. Live-only
        // heights are reported by `find_live_height_range`; this reports what is
        // reachable from the bulk store after migration.
        let inner = self.read_inner()?;
        Ok(contiguous_ranges(inner.bulk.keys().copied()))
    }

    async fn find_live_height_range(&self) -> WalletResult<Option<HeightRange>> {
        let inner = self.read_inner()?;
        let headers = &inner.headers;
        if headers.is_empty() {
            return Ok(None);
        }
        let mut min_h = u32::MAX;
        let mut max_h = u32::MIN;
        for h in headers.values() {
            if h.height < min_h {
                min_h = h.height;
            }
            if h.height > max_h {
                max_h = h.height;
            }
        }
        Ok(Some(HeightRange::new(min_h, max_h)))
    }

    async fn find_common_ancestor(
        &self,
        h1: &LiveBlockHeader,
        h2: &LiveBlockHeader,
    ) -> WalletResult<Option<LiveBlockHeader>> {
        let inner = self.read_inner()?;

        let id1 = match h1.header_id {
            Some(id) => id,
            None => match inner.hash_to_id.get(&h1.hash) {
                Some(&id) => id,
                None => return Ok(None),
            },
        };
        let id2 = match h2.header_id {
            Some(id) => id,
            None => match inner.hash_to_id.get(&h2.hash) {
                Some(&id) => id,
                None => return Ok(None),
            },
        };

        Ok(Self::find_common_ancestor_sync(
            self.reorg_height_threshold,
            &inner.headers,
            &inner.hash_to_id,
            id1,
            id2,
        ))
    }

    async fn find_reorg_depth(&self, new_header: &LiveBlockHeader) -> WalletResult<u32> {
        let tip = self.find_chain_tip_header().await?;
        match tip {
            Some(tip_header) => {
                if tip_header.hash == new_header.previous_hash {
                    // Extends current tip, no reorg
                    return Ok(0);
                }
                let ancestor = self.find_common_ancestor(&tip_header, new_header).await?;
                match ancestor {
                    Some(a) => Ok(tip_header.height.saturating_sub(a.height)),
                    None => Ok(0),
                }
            }
            None => Ok(0),
        }
    }
}

// ---------------------------------------------------------------------------
// ChaintracksStorageIngest
// ---------------------------------------------------------------------------

#[async_trait]
impl ChaintracksStorageIngest for MemoryStorage {
    async fn insert_header(&self, mut header: LiveBlockHeader) -> WalletResult<InsertHeaderResult> {
        // Work contributed by this single block. Combined with the parent's
        // cumulative chain work below so `chain_work` stays cumulative — matching
        // the TS `addWork(parent.chainWork, convertBitsToWork(header.bits))`.
        let block_work = calculate_work(header.bits);

        let mut inner = self.write_inner()?;
        let mut result = InsertHeaderResult::default();

        // 1. Check duplicate by hash (atomic with insertion -- no TOCTOU race)
        if inner.hash_to_id.contains_key(&header.hash) {
            result.dupe = true;
            return Ok(result);
        }

        // 2. Allocate ID
        let id = inner.next_id;
        inner.next_id += 1;
        header.header_id = Some(id);

        // 3. Find previous header, link it, and accumulate cumulative chain work.
        //    Storage is authoritative for chain_work: it always derives the
        //    cumulative value from the parent, ignoring any single-block value a
        //    caller may have supplied (matches TS `insertHeader`).
        match inner.hash_to_id.get(&header.previous_hash).copied() {
            Some(prev_id) => {
                header.previous_header_id = Some(prev_id);
                let parent_work = inner
                    .headers
                    .get(&prev_id)
                    .map(|p| p.chain_work.clone())
                    .unwrap_or_default();
                header.chain_work = add_work(&parent_work, &block_work);
            }
            None => {
                if header.previous_hash != ZERO_HASH {
                    result.no_prev = true;
                }
                // Genesis / first live header: cumulative work is its own work.
                header.chain_work = block_work;
            }
        }

        // 4. Determine if this header becomes the new tip
        let old_tip_id = inner.tip_id;
        let old_tip = old_tip_id.and_then(|tid| inner.headers.get(&tid).cloned());

        let mut becomes_tip = false;

        match &old_tip {
            Some(tip) => {
                // Fork choice is by cumulative work, not height: the new header
                // takes the tip iff it has strictly more work than the current
                // tip (TS `isMoreWork(chainWork, priorTip.chainWork)`).
                if is_more_work(&header.chain_work, &tip.chain_work) {
                    becomes_tip = true;
                }
            }
            None => {
                becomes_tip = true;
                result.no_tip = true;
            }
        }

        if becomes_tip {
            // Check if reorg
            let is_reorg = if let Some(ref tip) = old_tip {
                header.previous_hash != tip.hash
            } else {
                false
            };

            // Insert header into headers/hash_to_id first (inactive until verified) so
            // common-ancestor traversal can inspect it without mutating active indexes.
            header.is_active = false;
            header.is_chain_tip = false;
            inner.headers.insert(id, header.clone());
            inner.hash_to_id.insert(header.hash.clone(), id);
            result.added = true;

            if is_reorg {
                if let Some(old_id) = old_tip_id {
                    let has_ancestor = Self::find_common_ancestor_sync(
                        self.reorg_height_threshold,
                        &inner.headers,
                        &inner.hash_to_id,
                        old_id,
                        id,
                    )
                    .is_some();

                    if !has_ancestor {
                        // Fail-closed: refuse to switch tips or deactivate active chain
                        // when no common ancestor exists within reorg_height_threshold.
                        result.no_active_ancestor = true;
                        result.is_active_tip = false;
                        return Ok(result);
                    }

                    let (depth, deactivated) = self.handle_reorg(&mut inner, old_id, id);
                    result.reorg_depth = depth;
                    result.deactivated_headers = deactivated;
                }
            }

            // Unmark old tip
            if let Some(ref tip) = old_tip {
                let old_id = old_tip_id.unwrap();
                if let Some(old) = inner.headers.get_mut(&old_id) {
                    old.is_chain_tip = false;
                }
                result.prior_tip = Some(BlockHeader::from(tip.clone()));
            }

            // Mark new header active & tip and update active indexes
            if let Some(h) = inner.headers.get_mut(&id) {
                h.is_active = true;
                h.is_chain_tip = true;
            }
            inner.height_to_id.insert(header.height, id);
            inner.merkle_to_id.insert(header.merkle_root.clone(), id);
            inner.tip_id = Some(id);
            result.is_active_tip = true;
        } else {
            result.added = true;

            // Insert into indexes (not active, not tip)
            inner.headers.insert(id, header.clone());
            inner.hash_to_id.insert(header.hash.clone(), id);
            // Don't add to height_to_id or merkle_to_id since not active
        }

        Ok(result)
    }

    async fn insert_bulk_headers_batch(&self, headers: &[BlockHeader]) -> WalletResult<u32> {
        if headers.is_empty() {
            return Ok(0);
        }
        let mut inner = self.write_inner()?;
        let mut inserted = 0u32;
        for h in headers {
            if !inner.bulk.contains_key(&h.height) {
                inner.index_bulk_hash(&h.hash, h.height);
                inner
                    .bulk
                    .insert(h.height, PackedBulkHeader::from_block_header(h.clone()));
                inserted += 1;
            }
        }
        Ok(inserted)
    }

    async fn prune_live_block_headers(&self, active_tip_height: u32) -> WalletResult<u32> {
        let threshold = active_tip_height.saturating_sub(self.live_height_threshold);
        let mut inner = self.write_inner()?;

        let to_remove: Vec<u64> = inner
            .headers
            .iter()
            .filter(|(_, h)| !h.is_active && h.height < threshold)
            .map(|(&id, _)| id)
            .collect();

        let count = to_remove.len() as u32;
        for id in to_remove {
            if let Some(h) = inner.headers.remove(&id) {
                if inner.hash_to_id.get(&h.hash) == Some(&id) {
                    inner.hash_to_id.remove(&h.hash);
                }
                // Only evict height/merkle index entries if they still point to this pruned ID;
                // never evict active main-chain entries at the same height!
                if inner.height_to_id.get(&h.height) == Some(&id) {
                    inner.height_to_id.remove(&h.height);
                }
                if inner.merkle_to_id.get(&h.merkle_root) == Some(&id) {
                    inner.merkle_to_id.remove(&h.merkle_root);
                }
            }
        }

        crate::utility::maybe_shrink_map(&mut inner.headers);
        crate::utility::maybe_shrink_map(&mut inner.hash_to_id);
        crate::utility::maybe_shrink_map(&mut inner.height_to_id);
        crate::utility::maybe_shrink_map(&mut inner.merkle_to_id);

        Ok(count)
    }

    async fn migrate_live_to_bulk(&self, count: u32) -> WalletResult<u32> {
        if count == 0 {
            return Ok(0);
        }
        let mut inner = self.write_inner()?;

        // Never migrate the current chain tip: leaving it in the live window
        // keeps fork-choice and tip invariants intact (fail-closed). Candidates
        // are the oldest `count` *active* headers strictly below the tip.
        let tip_id = inner.tip_id;
        let mut candidates: Vec<LiveBlockHeader> = inner
            .headers
            .values()
            .filter(|h| h.is_active && Some(h.header_id.unwrap_or(0)) != tip_id)
            .cloned()
            .collect();
        candidates.sort_by_key(|h| h.height);
        candidates.truncate(count as usize);

        if candidates.is_empty() {
            return Ok(0);
        }

        let max_height = candidates.iter().map(|h| h.height).max().unwrap();

        // Archive the confirmed headers into bulk storage keyed by height.
        for h in &candidates {
            let bh = BlockHeader::from(h.clone());
            let hash = bh.hash.clone();
            let height = bh.height;
            let packed = PackedBulkHeader::from_block_header(bh);
            if let Some(old) = inner.bulk.insert(height, packed) {
                inner.unindex_bulk_entry(height, &old);
            }
            inner.index_bulk_hash(&hash, height);
        }
        let migrated = candidates.len() as u32;

        // Remove every live header at or below the highest migrated height —
        // active (now in bulk) and any stale forks alike. Mirrors TS
        // `deleteOlderLiveBlockHeaders(headers.at(-1).height)`.
        let to_remove: Vec<u64> = inner
            .headers
            .iter()
            .filter(|(_, h)| h.height <= max_height)
            .map(|(&id, _)| id)
            .collect();
        for id in to_remove {
            if let Some(h) = inner.headers.remove(&id) {
                if inner.hash_to_id.get(&h.hash) == Some(&id) {
                    inner.hash_to_id.remove(&h.hash);
                }
                if inner.height_to_id.get(&h.height) == Some(&id) {
                    inner.height_to_id.remove(&h.height);
                }
                if inner.merkle_to_id.get(&h.merkle_root) == Some(&id) {
                    inner.merkle_to_id.remove(&h.merkle_root);
                }
            }
        }

        crate::utility::maybe_shrink_map(&mut inner.headers);
        crate::utility::maybe_shrink_map(&mut inner.hash_to_id);
        crate::utility::maybe_shrink_map(&mut inner.height_to_id);
        crate::utility::maybe_shrink_map(&mut inner.merkle_to_id);

        Ok(migrated)
    }

    async fn delete_older_live_block_headers(&self, max_height: u32) -> WalletResult<u32> {
        let mut inner = self.write_inner()?;

        let to_remove: Vec<u64> = inner
            .headers
            .iter()
            .filter(|(_, h)| h.height <= max_height)
            .map(|(&id, _)| id)
            .collect();

        let count = to_remove.len() as u32;
        for id in to_remove {
            if let Some(h) = inner.headers.remove(&id) {
                if inner.hash_to_id.get(&h.hash) == Some(&id) {
                    inner.hash_to_id.remove(&h.hash);
                }
                if inner.height_to_id.get(&h.height) == Some(&id) {
                    inner.height_to_id.remove(&h.height);
                }
                if inner.merkle_to_id.get(&h.merkle_root) == Some(&id) {
                    inner.merkle_to_id.remove(&h.merkle_root);
                }
            }
        }

        // If deleted headers included the tip, clear it
        if let Some(tid) = inner.tip_id {
            if !inner.headers.contains_key(&tid) {
                inner.tip_id = None;
            }
        }

        crate::utility::maybe_shrink_map(&mut inner.headers);
        crate::utility::maybe_shrink_map(&mut inner.hash_to_id);
        crate::utility::maybe_shrink_map(&mut inner.height_to_id);
        crate::utility::maybe_shrink_map(&mut inner.merkle_to_id);

        Ok(count)
    }

    async fn make_available(&self) -> WalletResult<()> {
        Ok(())
    }

    async fn migrate_latest(&self) -> WalletResult<()> {
        Ok(())
    }

    async fn drop_all_data(&self) -> WalletResult<()> {
        let mut inner = self.write_inner()?;
        inner.headers.clear();
        inner.headers.shrink_to(0);
        inner.hash_to_id.clear();
        inner.hash_to_id.shrink_to(0);
        inner.height_to_id.clear();
        inner.height_to_id.shrink_to(0);
        inner.merkle_to_id.clear();
        inner.merkle_to_id.shrink_to(0);
        inner.bulk.clear();
        inner.bulk_hash_prefix.clear();
        inner.bulk_hash_prefix.shrink_to(0);
        inner.bulk_hash_overflow.clear();
        inner.bulk_hash_overflow.shrink_to(0);
        inner.next_id = 1;
        inner.tip_id = None;
        Ok(())
    }

    async fn destroy(&self) -> WalletResult<()> {
        self.drop_all_data().await
    }
}

// ---------------------------------------------------------------------------
// ChaintracksStorage
// ---------------------------------------------------------------------------

#[async_trait]
impl ChaintracksStorage for MemoryStorage {
    fn storage_type(&self) -> &str {
        "memory"
    }

    async fn is_available(&self) -> bool {
        true
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_header(height: u32, prev_hash: &str, hash: &str) -> LiveBlockHeader {
        LiveBlockHeader {
            version: 1,
            previous_hash: prev_hash.to_string(),
            merkle_root: format!("merkle_{hash}"),
            time: 1231006505 + height,
            bits: 0x1d00ffff,
            nonce: height,
            height,
            hash: hash.to_string(),
            chain_work: calculate_work(0x1d00ffff),
            is_chain_tip: false,
            is_active: false,
            header_id: None,
            previous_header_id: None,
        }
    }

    /// Header with explicit difficulty `bits` and empty chain_work so storage
    /// computes the cumulative value. Used by the fork-choice-by-work tests.
    fn header_bits(height: u32, prev_hash: &str, hash: &str, bits: u32) -> LiveBlockHeader {
        LiveBlockHeader {
            version: 1,
            previous_hash: prev_hash.to_string(),
            merkle_root: format!("merkle_{hash}"),
            time: 1231006505 + height,
            bits,
            nonce: height,
            height,
            hash: hash.to_string(),
            chain_work: String::new(),
            is_chain_tip: false,
            is_active: false,
            header_id: None,
            previous_header_id: None,
        }
    }

    // Compact difficulty values whose work differs by ~65536x (compact exponent
    // 0x1b vs 0x1d), so a couple of high-difficulty blocks outweigh many low ones.
    const LOW_BITS: u32 = 0x1d00ffff;
    const HIGH_BITS: u32 = 0x1b00ffff;

    #[tokio::test]
    async fn test_memory_storage_basic() {
        let storage = MemoryStorage::new(Chain::Main);
        assert_eq!(storage.storage_type(), "memory");
        assert!(storage.is_available().await);
        assert_eq!(storage.header_count(), 0);
        let tip = storage.find_chain_tip_header().await.unwrap();
        assert!(tip.is_none());
    }

    #[tokio::test]
    async fn test_chain_growth() {
        let storage = MemoryStorage::new(Chain::Main);

        let genesis = create_test_header(0, ZERO_HASH, "hash0");
        let block1 = create_test_header(1, "hash0", "hash1");
        let block2 = create_test_header(2, "hash1", "hash2");

        storage.insert_header(genesis).await.unwrap();
        storage.insert_header(block1).await.unwrap();
        storage.insert_header(block2).await.unwrap();

        let tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        assert_eq!(tip.height, 2);
        assert_eq!(tip.hash, "hash2");

        let h1 = storage.find_header_for_height(1).await.unwrap().unwrap();
        assert_eq!(h1.hash, "hash1");
    }

    #[tokio::test]
    async fn test_duplicate_detection() {
        let storage = MemoryStorage::new(Chain::Main);

        let header = create_test_header(0, ZERO_HASH, "hash0");
        let r1 = storage.insert_header(header.clone()).await.unwrap();
        assert!(r1.added);
        assert!(!r1.dupe);

        let r2 = storage.insert_header(header).await.unwrap();
        assert!(r2.dupe);
        assert_eq!(storage.header_count(), 1);
    }

    #[tokio::test]
    async fn test_hash_lookup() {
        let storage = MemoryStorage::new(Chain::Main);

        let header = create_test_header(0, ZERO_HASH, "hash0");
        storage.insert_header(header).await.unwrap();

        let found = storage
            .find_live_header_for_block_hash("hash0")
            .await
            .unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().hash, "hash0");

        let not_found = storage
            .find_live_header_for_block_hash("nonexistent")
            .await
            .unwrap();
        assert!(not_found.is_none());
    }

    #[tokio::test]
    async fn test_merkle_root_lookup() {
        let storage = MemoryStorage::new(Chain::Main);

        let header = create_test_header(0, ZERO_HASH, "hash0");
        storage.insert_header(header).await.unwrap();

        // Active header should be findable by merkle root
        let found = storage
            .find_live_header_for_merkle_root("merkle_hash0")
            .await
            .unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().merkle_root, "merkle_hash0");
    }

    #[tokio::test]
    async fn test_live_height_range() {
        let storage = MemoryStorage::new(Chain::Main);

        let range = storage.find_live_height_range().await.unwrap();
        assert!(range.is_none());

        let genesis = create_test_header(0, ZERO_HASH, "hash0");
        let block1 = create_test_header(1, "hash0", "hash1");
        storage.insert_header(genesis).await.unwrap();
        storage.insert_header(block1).await.unwrap();

        let range = storage.find_live_height_range().await.unwrap().unwrap();
        assert_eq!(range.low, 0);
        assert_eq!(range.high, 1);
    }

    #[tokio::test]
    async fn test_storage_type_and_chain() {
        let storage = MemoryStorage::new(Chain::Test);
        assert_eq!(storage.storage_type(), "memory");
        assert_eq!(storage.chain(), Chain::Test);
    }

    #[tokio::test]
    async fn test_default_thresholds() {
        let storage = MemoryStorage::new(Chain::Main);
        assert_eq!(storage.live_height_threshold(), 2000);
        assert_eq!(storage.reorg_height_threshold(), 400);
    }

    #[tokio::test]
    async fn test_custom_thresholds() {
        let storage = MemoryStorage::with_thresholds(Chain::Main, 500, 100);
        assert_eq!(storage.live_height_threshold(), 500);
        assert_eq!(storage.reorg_height_threshold(), 100);
    }

    #[tokio::test]
    async fn test_headers_bytes_serialization() {
        let storage = MemoryStorage::new(Chain::Main);

        let header = create_test_header(0, ZERO_HASH, "hash0");
        storage.insert_header(header).await.unwrap();

        let bytes = storage.get_headers_bytes(0, 1).await.unwrap();
        assert_eq!(bytes.len(), 80);
    }

    #[tokio::test]
    async fn test_headers_bytes_multiple() {
        let storage = MemoryStorage::new(Chain::Main);

        let genesis = create_test_header(0, ZERO_HASH, "hash0");
        let block1 = create_test_header(1, "hash0", "hash1");
        storage.insert_header(genesis).await.unwrap();
        storage.insert_header(block1).await.unwrap();

        let bytes = storage.get_headers_bytes(0, 2).await.unwrap();
        assert_eq!(bytes.len(), 160);
    }

    #[tokio::test]
    async fn test_drop_all_data() {
        let storage = MemoryStorage::new(Chain::Main);

        let genesis = create_test_header(0, ZERO_HASH, "hash0");
        storage.insert_header(genesis).await.unwrap();
        assert_eq!(storage.header_count(), 1);

        storage.drop_all_data().await.unwrap();
        assert_eq!(storage.header_count(), 0);
        assert!(storage.find_chain_tip_header().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_destroy() {
        let storage = MemoryStorage::new(Chain::Main);

        let genesis = create_test_header(0, ZERO_HASH, "hash0");
        storage.insert_header(genesis).await.unwrap();
        assert_eq!(storage.header_count(), 1);

        storage.destroy().await.unwrap();
        assert_eq!(storage.header_count(), 0);
        assert!(storage.find_chain_tip_header().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_make_available_and_migrate() {
        let storage = MemoryStorage::new(Chain::Main);
        storage.make_available().await.unwrap();
        storage.migrate_latest().await.unwrap();
        // No-ops succeed without error
    }

    #[tokio::test]
    async fn test_available_height_ranges() {
        let storage = MemoryStorage::new(Chain::Main);
        let ranges = storage.get_available_height_ranges().await.unwrap();
        assert!(ranges.is_empty());
    }

    #[tokio::test]
    async fn test_migrate_live_to_bulk_empty() {
        let storage = MemoryStorage::new(Chain::Main);
        // Nothing to migrate from empty storage.
        let count = storage.migrate_live_to_bulk(100).await.unwrap();
        assert_eq!(count, 0);
        assert_eq!(storage.bulk_count(), 0);
    }

    #[tokio::test]
    async fn test_migrate_live_to_bulk_moves_old_heights() {
        let storage = MemoryStorage::new(Chain::Main);

        // Build a linear active chain of heights 0..=5.
        storage
            .insert_header(create_test_header(0, ZERO_HASH, "hash0"))
            .await
            .unwrap();
        for i in 1..=5u32 {
            storage
                .insert_header(create_test_header(
                    i,
                    &format!("hash{}", i - 1),
                    &format!("hash{i}"),
                ))
                .await
                .unwrap();
        }
        assert_eq!(storage.header_count(), 6);
        assert_eq!(storage.bulk_count(), 0);

        // Capture the merkle root of height 1 before migration.
        let root_at_1 = storage
            .find_header_for_height(1)
            .await
            .unwrap()
            .unwrap()
            .merkle_root;

        // Migrate the oldest 3 headers (heights 0,1,2) into bulk storage.
        let migrated = storage.migrate_live_to_bulk(3).await.unwrap();
        assert_eq!(migrated, 3);

        // Live table shrank by 3 (bounded); bulk gained 3 (archived).
        assert_eq!(storage.header_count(), 3);
        assert_eq!(storage.bulk_count(), 3);

        // Migrated heights are gone from the LIVE table...
        assert!(storage
            .find_live_header_for_block_hash("hash1")
            .await
            .unwrap()
            .is_none());

        // ...but still reachable via find_header_for_height (bulk fallback).
        let h1 = storage.find_header_for_height(1).await.unwrap().unwrap();
        assert_eq!(h1.hash, "hash1");
        assert_eq!(h1.merkle_root, root_at_1);

        // is_valid_root_for_height's mechanism (find_header_for_height + merkle
        // equality) still validates a migrated, buried height.
        let valid = storage
            .find_header_for_height(1)
            .await
            .unwrap()
            .map(|h| h.merkle_root == root_at_1)
            .unwrap_or(false);
        assert!(
            valid,
            "merkle root must still validate for a migrated height"
        );

        // Bulk range covers 0..=2; live range is now 3..=5.
        assert_eq!(
            storage.get_available_height_ranges().await.unwrap(),
            vec![HeightRange::new(0, 2)]
        );
        let live = storage.find_live_height_range().await.unwrap().unwrap();
        assert_eq!(live.low, 3);
        assert_eq!(live.high, 5);

        // A byte range spanning the bulk/live boundary returns every header.
        let bytes = storage.get_headers_bytes(0, 6).await.unwrap();
        assert_eq!(bytes.len(), 80 * 6);
    }

    #[tokio::test]
    async fn test_migrate_never_removes_tip() {
        let storage = MemoryStorage::new(Chain::Main);
        storage
            .insert_header(create_test_header(0, ZERO_HASH, "hash0"))
            .await
            .unwrap();
        storage
            .insert_header(create_test_header(1, "hash0", "hash1"))
            .await
            .unwrap();

        // Asking to migrate more than exist must still retain the chain tip.
        let migrated = storage.migrate_live_to_bulk(100).await.unwrap();
        assert_eq!(migrated, 1); // only height 0; height 1 is the tip
        assert_eq!(storage.header_count(), 1);
        assert_eq!(storage.bulk_count(), 1);
        let tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        assert_eq!(tip.hash, "hash1");
    }

    #[tokio::test]
    async fn test_no_prev_header() {
        let storage = MemoryStorage::new(Chain::Main);

        // Insert an orphan header whose previous_hash doesn't point to any stored header
        let orphan = create_test_header(5, "unknown_prev", "orphan_hash");
        let result = storage.insert_header(orphan).await.unwrap();
        assert!(result.no_prev);
    }

    #[tokio::test]
    async fn test_get_live_headers_sorted() {
        let storage = MemoryStorage::new(Chain::Main);

        let genesis = create_test_header(0, ZERO_HASH, "hash0");
        let block1 = create_test_header(1, "hash0", "hash1");
        let block2 = create_test_header(2, "hash1", "hash2");
        storage.insert_header(genesis).await.unwrap();
        storage.insert_header(block1).await.unwrap();
        storage.insert_header(block2).await.unwrap();

        let live = storage.get_live_headers().await.unwrap();
        assert_eq!(live.len(), 3);
        // Sorted descending by height
        assert_eq!(live[0].height, 2);
        assert_eq!(live[1].height, 1);
        assert_eq!(live[2].height, 0);
    }

    #[tokio::test]
    async fn test_get_active_headers() {
        let storage = MemoryStorage::new(Chain::Main);

        let genesis = create_test_header(0, ZERO_HASH, "hash0");
        let block1 = create_test_header(1, "hash0", "hash1");
        storage.insert_header(genesis).await.unwrap();
        storage.insert_header(block1).await.unwrap();

        let active = storage.get_active_headers();
        // All headers in a linear chain should be active
        assert!(!active.is_empty());
        for h in &active {
            assert!(h.is_active);
        }
    }

    #[tokio::test]
    async fn test_get_fork_headers_empty() {
        let storage = MemoryStorage::new(Chain::Main);

        let genesis = create_test_header(0, ZERO_HASH, "hash0");
        let block1 = create_test_header(1, "hash0", "hash1");
        storage.insert_header(genesis).await.unwrap();
        storage.insert_header(block1).await.unwrap();

        let forks = storage.get_fork_headers();
        // Linear chain should have no forks
        assert!(forks.is_empty());
    }

    #[tokio::test]
    async fn test_find_children() {
        let storage = MemoryStorage::new(Chain::Main);

        let genesis = create_test_header(0, ZERO_HASH, "hash0");
        let block1 = create_test_header(1, "hash0", "hash1");
        storage.insert_header(genesis).await.unwrap();
        storage.insert_header(block1).await.unwrap();

        let children = storage.find_children("hash0");
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].hash, "hash1");
    }

    #[tokio::test]
    async fn test_merkle_root_lookup_inactive() {
        let storage = MemoryStorage::new(Chain::Main);

        // Lookup a merkle root that doesn't exist
        let found = storage
            .find_live_header_for_merkle_root("nonexistent_merkle")
            .await
            .unwrap();
        assert!(found.is_none());
    }

    #[tokio::test]
    async fn test_pruning() {
        let storage = MemoryStorage::with_thresholds(Chain::Main, 2, 400);

        // Build a chain of 5 blocks
        let genesis = create_test_header(0, ZERO_HASH, "hash0");
        let block1 = create_test_header(1, "hash0", "hash1");
        let block2 = create_test_header(2, "hash1", "hash2");
        let block3 = create_test_header(3, "hash2", "hash3");
        let block4 = create_test_header(4, "hash3", "hash4");
        storage.insert_header(genesis).await.unwrap();
        storage.insert_header(block1).await.unwrap();
        storage.insert_header(block2).await.unwrap();
        storage.insert_header(block3).await.unwrap();
        storage.insert_header(block4).await.unwrap();

        assert_eq!(storage.header_count(), 5);

        // Add a fork header at height 2 (not active)
        let mut fork = create_test_header(2, "hash1", "fork_hash2");
        fork.is_active = false;
        // Insert it -- it won't become tip because the chain already has height 4
        storage.insert_header(fork).await.unwrap();
        assert_eq!(storage.header_count(), 6);

        // Prune with active tip height 4, threshold 2 => remove inactive below height 2
        let pruned = storage.prune_live_block_headers(4).await.unwrap();
        // threshold = tip - live_height_threshold = 4 - 2 = 2.
        // Pruning removes inactive headers with height < 2.
        // All main-chain headers (heights 0-4) are active; the fork at height 2 is
        // inactive but height 2 is NOT below the threshold of 2, so nothing is pruned.
        assert_eq!(pruned, 0);
    }

    #[tokio::test]
    async fn test_delete_older() {
        let storage = MemoryStorage::new(Chain::Main);

        let genesis = create_test_header(0, ZERO_HASH, "hash0");
        let block1 = create_test_header(1, "hash0", "hash1");
        let block2 = create_test_header(2, "hash1", "hash2");
        storage.insert_header(genesis).await.unwrap();
        storage.insert_header(block1).await.unwrap();
        storage.insert_header(block2).await.unwrap();

        assert_eq!(storage.header_count(), 3);

        let deleted = storage.delete_older_live_block_headers(1).await.unwrap();
        assert_eq!(deleted, 2); // heights 0 and 1
        assert_eq!(storage.header_count(), 1);
    }

    #[tokio::test]
    async fn test_common_ancestor_same_chain() {
        let storage = MemoryStorage::new(Chain::Main);

        let genesis = create_test_header(0, ZERO_HASH, "hash0");
        let block1 = create_test_header(1, "hash0", "hash1");
        let block2 = create_test_header(2, "hash1", "hash2");
        storage.insert_header(genesis).await.unwrap();
        storage.insert_header(block1).await.unwrap();
        storage.insert_header(block2).await.unwrap();

        let h1 = storage
            .find_live_header_for_block_hash("hash1")
            .await
            .unwrap()
            .unwrap();
        let h2 = storage
            .find_live_header_for_block_hash("hash2")
            .await
            .unwrap()
            .unwrap();

        let ancestor = storage.find_common_ancestor(&h1, &h2).await.unwrap();
        assert!(ancestor.is_some());
        let a = ancestor.unwrap();
        assert_eq!(a.hash, "hash1");
    }

    #[tokio::test]
    async fn test_find_reorg_depth() {
        let storage = MemoryStorage::new(Chain::Main);

        let genesis = create_test_header(0, ZERO_HASH, "hash0");
        let block1 = create_test_header(1, "hash0", "hash1");
        storage.insert_header(genesis).await.unwrap();
        storage.insert_header(block1).await.unwrap();

        // A header extending the current tip should have reorg depth 0
        let block2 = create_test_header(2, "hash1", "hash2");
        let depth = storage.find_reorg_depth(&block2).await.unwrap();
        assert_eq!(depth, 0);
    }

    #[tokio::test]
    async fn test_batch_insert() {
        let storage = MemoryStorage::new(Chain::Main);

        let headers = vec![
            create_test_header(0, ZERO_HASH, "hash0"),
            create_test_header(1, "hash0", "hash1"),
            create_test_header(2, "hash1", "hash2"),
        ];

        let results = storage.insert_headers_batch(headers).await.unwrap();
        assert_eq!(results.len(), 3);
        assert!(results.iter().all(|r| r.added));
        assert_eq!(storage.header_count(), 3);
    }

    #[tokio::test]
    async fn test_get_headers_at_height() {
        let storage = MemoryStorage::new(Chain::Main);

        let genesis = create_test_header(0, ZERO_HASH, "hash0");
        storage.insert_header(genesis).await.unwrap();

        let at_0 = storage.get_headers_at_height(0);
        assert_eq!(at_0.len(), 1);
        assert_eq!(at_0[0].hash, "hash0");

        let at_99 = storage.get_headers_at_height(99);
        assert!(at_99.is_empty());
    }

    #[tokio::test]
    async fn test_reorg_execution() {
        let storage = MemoryStorage::new(Chain::Test);

        // Build main chain: genesis -> A -> B
        let genesis = create_test_header(0, &"0".repeat(64), "hash_0");
        storage.insert_header(genesis).await.unwrap();
        let a = create_test_header(1, "hash_0", "hash_a");
        storage.insert_header(a).await.unwrap();
        let b = create_test_header(2, "hash_a", "hash_b");
        storage.insert_header(b).await.unwrap();

        // Verify tip is B at height 2
        let tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        assert_eq!(tip.hash, "hash_b");

        // Build competing fork from genesis: genesis -> C -> D -> E (longer)
        let c = create_test_header(1, "hash_0", "hash_c");
        storage.insert_header(c).await.unwrap();
        let d = create_test_header(2, "hash_c", "hash_d");
        storage.insert_header(d).await.unwrap();
        let e = create_test_header(3, "hash_d", "hash_e");
        let r = storage.insert_header(e).await.unwrap();

        // Verify reorg happened
        assert!(r.added);
        assert!(r.is_active_tip);
        assert!(
            r.reorg_depth > 0,
            "Expected reorg_depth > 0, got {}",
            r.reorg_depth
        );
        assert!(
            !r.deactivated_headers.is_empty(),
            "Expected deactivated headers"
        );

        // New tip should be E at height 3
        let tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        assert_eq!(tip.hash, "hash_e");
        assert_eq!(tip.height, 3);

        // Old chain headers (A, B) should be inactive
        let a_header = storage
            .find_live_header_for_block_hash("hash_a")
            .await
            .unwrap()
            .unwrap();
        assert!(!a_header.is_active, "hash_a should be inactive after reorg");
        let b_header = storage
            .find_live_header_for_block_hash("hash_b")
            .await
            .unwrap()
            .unwrap();
        assert!(!b_header.is_active, "hash_b should be inactive after reorg");

        // New chain headers should be active and findable by height
        let h1 = storage.find_header_for_height(1).await.unwrap().unwrap();
        assert_eq!(h1.hash, "hash_c");
        let h2 = storage.find_header_for_height(2).await.unwrap().unwrap();
        assert_eq!(h2.hash, "hash_d");
    }

    #[tokio::test]
    async fn test_tip_selection_ignores_longer_lower_work_fork() {
        let storage = MemoryStorage::new(Chain::Main);

        // Main chain: genesis(low) -> a1(high) -> a2(high) at height 2.
        storage
            .insert_header(header_bits(0, ZERO_HASH, "g", LOW_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(1, "g", "a1", HIGH_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(2, "a1", "a2", HIGH_BITS))
            .await
            .unwrap();

        // Competing fork that is one block LONGER but all low difficulty:
        // genesis -> b1 -> b2 -> b3 at height 3.
        storage
            .insert_header(header_bits(1, "g", "b1", LOW_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(2, "b1", "b2", LOW_BITS))
            .await
            .unwrap();
        let r = storage
            .insert_header(header_bits(3, "b2", "b3", LOW_BITS))
            .await
            .unwrap();

        // Despite being taller, the lower-work fork must NOT take the tip.
        assert!(
            !r.is_active_tip,
            "longer but lower-work fork must not become the tip"
        );
        let tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        assert_eq!(tip.hash, "a2");
        assert_eq!(tip.height, 2);
        let b3 = storage
            .find_live_header_for_block_hash("b3")
            .await
            .unwrap()
            .unwrap();
        assert!(!b3.is_active, "fork header must remain inactive");
    }

    #[tokio::test]
    async fn test_equal_height_higher_work_fork_takes_tip() {
        let storage = MemoryStorage::new(Chain::Main);

        // Main chain: genesis -> a1 -> a2, all low difficulty. Tip a2 at height 2.
        storage
            .insert_header(header_bits(0, ZERO_HASH, "g", LOW_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(1, "g", "a1", LOW_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(2, "a1", "a2", LOW_BITS))
            .await
            .unwrap();

        // Fork at height 1 with low work does not yet outweigh the tip.
        let r1 = storage
            .insert_header(header_bits(1, "g", "b1", LOW_BITS))
            .await
            .unwrap();
        assert!(!r1.is_active_tip);

        // b2 sits at the SAME height as the tip but carries a high-difficulty
        // block, giving the fork strictly more cumulative work -> it takes tip.
        let r2 = storage
            .insert_header(header_bits(2, "b1", "b2", HIGH_BITS))
            .await
            .unwrap();
        assert!(
            r2.is_active_tip,
            "equal-height higher-work fork must take the tip"
        );
        assert!(r2.reorg_depth > 0, "expected a reorg");

        let tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        assert_eq!(tip.hash, "b2");
        assert_eq!(tip.height, 2);

        let a2 = storage
            .find_live_header_for_block_hash("a2")
            .await
            .unwrap()
            .unwrap();
        assert!(!a2.is_active, "old chain must be deactivated");
        let b2 = storage
            .find_live_header_for_block_hash("b2")
            .await
            .unwrap()
            .unwrap();
        assert!(b2.is_active, "new higher-work chain must be active");
    }

    #[tokio::test]
    async fn test_chain_work_accumulates_across_chain() {
        let storage = MemoryStorage::new(Chain::Main);

        storage
            .insert_header(header_bits(0, ZERO_HASH, "g", LOW_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(1, "g", "h1", LOW_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(2, "h1", "h2", LOW_BITS))
            .await
            .unwrap();
        storage
            .insert_header(header_bits(3, "h2", "h3", LOW_BITS))
            .await
            .unwrap();

        let tip = storage.find_chain_tip_header().await.unwrap().unwrap();
        let w = calculate_work(LOW_BITS);
        // Cumulative work of the 4-block chain equals the sum of per-block work.
        let expected = add_work(&add_work(&add_work(&w, &w), &w), &w);
        assert_eq!(tip.chain_work, expected);
        assert_ne!(
            tip.chain_work, w,
            "tip chain_work must be cumulative, not single-block"
        );
    }

    #[tokio::test]
    async fn test_bulk_hash_index_and_get_headers_bytes_bounds() {
        let storage = MemoryStorage::new(Chain::Main);

        // Insert 20 bulk headers and verify O(1) hash lookup finds them all.
        let mut bulk = Vec::new();
        for i in 0..20u32 {
            let prev = if i == 0 {
                ZERO_HASH.to_string()
            } else {
                format!("{:064x}", i)
            };
            bulk.push(BlockHeader {
                version: 1,
                previous_hash: prev,
                merkle_root: format!("{:064x}", 1000 + i),
                time: 1_700_000_000 + i,
                bits: LOW_BITS,
                nonce: i,
                height: i,
                hash: format!("{:064x}", i + 1),
            });
        }
        assert_eq!(storage.insert_bulk_headers_batch(&bulk).await.unwrap(), 20);

        let found = storage
            .find_header_for_block_hash(&format!("{:064x}", 15))
            .await
            .unwrap()
            .expect("bulk header must be indexed by hash");
        assert_eq!(found.height, 14);

        // Overflowing height + count must not panic or over-allocate.
        let empty = storage.get_headers_bytes(u32::MAX, 100).await.unwrap();
        assert!(empty.is_empty());

        // drop_all_data clears the bulk hash index as well.
        storage.drop_all_data().await.unwrap();
        assert!(storage
            .find_header_for_block_hash(&format!("{:064x}", 15))
            .await
            .unwrap()
            .is_none());
    }
}
