//! Storage createAction implementation.
//!
//! Orchestrates UTXO selection, change generation, record creation, and
//! label/output linking within a database transaction.
//! Ported from wallet-toolbox/src/storage/methods/createAction.ts.

use chrono::Utc;

use std::collections::{BTreeSet, HashSet};

use crate::error::{WalletError, WalletResult};
use crate::status::TransactionStatus;
use crate::storage::action_types::{
    FixedInput, FixedOutput, GenerateChangeSdkArgs, StorageCreateActionArgs,
    StorageCreateActionResult, StorageCreateTransactionSdkInput, StorageCreateTransactionSdkOutput,
    StorageFeeModel,
};
use crate::storage::beef::TrustSelf;
use crate::storage::find_args::{
    FindOutputBasketsArgs, FindOutputsArgs, FindTransactionsArgs, OutputBasketPartial,
    OutputPartial, TransactionPartial,
};
use crate::storage::methods::generate_change::{generate_change_sdk_with_no_send, AvailableChange};
use crate::storage::traits::provider::StorageProvider;
use crate::storage::traits::reader_writer::StorageReaderWriter;
use crate::storage::{verify_one, TrxToken};
use crate::tables::{Output, OutputBasket, Transaction};
use crate::types::StorageProvidedBy;

/// Simple hex encoding (avoids hex crate dependency).
fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Simple hex decoding (avoids hex crate dependency).
fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .filter_map(|i| {
            if i + 2 <= hex.len() {
                u8::from_str_radix(&hex[i..i + 2], 16).ok()
            } else {
                None
            }
        })
        .collect()
}

/// Default fee model if none provided by storage settings.
fn default_fee_model() -> StorageFeeModel {
    StorageFeeModel::default()
}

/// Generate a random base64 string of the given byte count.
///
/// Routed through `conformance_entropy::fill_random` so the funded
/// conformance recorder/replayer can pin the reference and change-derivation
/// entropy; with no seed set (production) this is the thread RNG.
fn random_bytes_base64(count: usize) -> String {
    use base64::Engine;
    let mut bytes = vec![0u8; count];
    crate::utility::conformance_entropy::fill_random(&mut bytes);
    base64::engine::general_purpose::STANDARD.encode(&bytes)
}

/// A random source that repeats `random_vals` when supplied, else draws fresh
/// entropy.
///
/// Port of TS `repeatableRandom` (actionPlanning.ts). Supplied values cycle
/// (shift-then-push) rather than being consumed, so a short list still serves a
/// long shuffle. Fresh draws go through `conformance_entropy` so a seeded
/// recording/replay session reproduces the same permutation.
fn repeatable_random(random_vals: Option<&[f64]>) -> impl FnMut() -> f64 + '_ {
    let mut vals: std::collections::VecDeque<f64> =
        random_vals.unwrap_or(&[]).iter().copied().collect();
    move || match vals.pop_front() {
        Some(v) => {
            vals.push_back(v);
            v
        }
        None => {
            let mut bytes = [0u8; 4];
            crate::utility::conformance_entropy::fill_random(&mut bytes);
            u32::from_be_bytes(bytes) as f64 / 4294967296.0
        }
    }
}

/// The permutation of `0..len` to assign as vouts.
///
/// Port of TS `randomizeOutputVouts` (actionPlanning.ts): a Fisher-Yates
/// shuffle walked from the top down, assigning `vouts[i]` to the i-th output.
/// Only the vout VALUES move — the output array keeps its order (caller
/// outputs, then change), which is what lets the signer match storage's
/// `outputs[i]` to `args.outputs[i]` (GHSA-36f9-7rg5-cpf8).
fn randomized_vouts(len: usize, random_vals: Option<&[f64]>) -> WalletResult<Vec<u32>> {
    if random_vals.is_some_and(|values| values.iter().any(|value| !(0.0..1.0).contains(value))) {
        return Err(WalletError::InvalidParameter {
            parameter: "randomVals".to_string(),
            must_be: "values in the range [0, 1)".to_string(),
        });
    }
    let mut next_random = repeatable_random(random_vals);
    let mut vouts: Vec<u32> = (0..len as u32).collect();
    for current in (1..=len).rev() {
        // Production entropy and validated injected values are both in [0, 1),
        // which makes the Fisher-Yates index calculation safe without a clamp.
        let random_index = (next_random() * current as f64).floor() as usize;
        vouts.swap(current - 1, random_index);
    }
    Ok(vouts)
}

/// Create a new transaction in storage.
///
/// Validates inputs, creates Transaction record, processes labels,
/// selects UTXOs, generates change, creates Output records, and
/// returns the complete result needed to build the Bitcoin transaction.
///
/// All operations happen within a database transaction for atomicity.
pub async fn storage_create_action<S: StorageReaderWriter + ?Sized>(
    storage: &S,
    user_id: i64,
    args: &StorageCreateActionArgs,
    _trx: Option<&TrxToken>,
) -> WalletResult<StorageCreateActionResult> {
    let now = Utc::now().naive_utc();

    // --- Find the default change basket ---
    let change_basket_name = "default";
    let change_basket = verify_one(
        storage
            .find_output_baskets(
                &FindOutputBasketsArgs {
                    partial: OutputBasketPartial {
                        user_id: Some(user_id),
                        name: Some(change_basket_name.to_string()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                _trx,
            )
            .await?,
    )?;

    // --- Begin database transaction ---
    let db_trx = storage.begin_transaction().await?;

    let result = do_create_action(storage, user_id, args, &change_basket, &db_trx, now).await;

    match result {
        Ok(r) => {
            storage.commit_transaction(db_trx).await?;
            Ok(r)
        }
        Err(e) => {
            // Rollback on any error
            let _ = storage.rollback_transaction(db_trx).await;
            Err(e)
        }
    }
}

/// Merge BEEF data from allocated inputs into the result's input_beef.
///
/// The signer needs BEEF proof data for ALL inputs — storage-allocated change
/// AND caller-named (`providedBy: you`) inputs alike; gating on
/// `providedBy == storage` was the rust-mpc#352 defect (a wallet-minted
/// output spent by outpoint contributed no ancestor, so the eventual Atomic
/// BEEF violated the BRC-95 closure). This function walks every input,
/// fetches its BEEF from storage when the assembled BEEF does not already
/// carry it, and merges everything into a single BEEF. Fail closed: an input
/// whose ancestry is neither in the caller's inputBEEF nor producible from
/// storage is an error naming the txid — never a silently partial BEEF.
///
/// This must be called AFTER storage_create_action and AFTER the db transaction
/// is committed, so the committed data is readable.
///
/// Matches TS: mergeAllocatedChangeBeefs(storage, userId, vargs, allocatedChange, beef)
pub async fn merge_input_beef(
    storage: &dyn StorageProvider,
    user_id: i64,
    result: &mut StorageCreateActionResult,
) -> WalletResult<()> {
    use bsv::transaction::beef::{Beef, BEEF_V2};
    use std::collections::VecDeque;

    let mut beef = Beef::new(BEEF_V2);

    // #475: Parse caller-provided input_beef and prune unrelated branches so
    // only the transitive ancestry closure of `result.inputs` is retained.
    if let Some(ref ib) = result.input_beef {
        if !ib.is_empty() && !result.inputs.is_empty() {
            let mut caller_beef = Beef::new(BEEF_V2);
            caller_beef.merge_beef_from_binary(ib).map_err(|e| {
                WalletError::Internal(format!(
                    "Failed to merge caller-provided inputBEEF ({} bytes): {e}",
                    ib.len()
                ))
            })?;

            // Walk transitive ancestor closure starting from declared inputs.
            let mut queue: VecDeque<String> = VecDeque::new();
            let mut keep: HashSet<String> = HashSet::new();
            for input in &result.inputs {
                if !input.source_txid.is_empty() && keep.insert(input.source_txid.clone()) {
                    queue.push_back(input.source_txid.clone());
                }
            }
            while let Some(txid) = queue.pop_front() {
                if let Some(btx) = caller_beef.find_txid(&txid) {
                    // Proven transactions (with a BUMP) terminate ancestry walk.
                    if btx.bump_index.is_none() {
                        if let Some(ref tx) = btx.tx {
                            for inp in &tx.inputs {
                                if let Some(ref parent) = inp.source_txid {
                                    if !parent.is_empty() && keep.insert(parent.clone()) {
                                        queue.push_back(parent.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Copy only kept entries (preserving topological order from caller_beef).
            for btx in &caller_beef.txs {
                if !keep.contains(&btx.txid) {
                    continue;
                }
                let merged_bump_idx = match btx.bump_index {
                    Some(bi) => {
                        let bump = caller_beef.bumps.get(bi).ok_or_else(|| {
                            WalletError::Internal(format!(
                                "Caller inputBEEF tx {} references missing bump index {bi}",
                                btx.txid
                            ))
                        })?;
                        Some(beef.merge_bump(bump).map_err(|e| {
                            WalletError::Internal(format!(
                                "Failed to merge BUMP for caller inputBEEF tx {}: {e}",
                                btx.txid
                            ))
                        })?)
                    }
                    None => None,
                };
                if let Some(ref tx) = btx.tx {
                    let mut raw = Vec::new();
                    tx.to_binary(&mut raw).map_err(|e| {
                        WalletError::Internal(format!(
                            "Failed to serialize caller inputBEEF tx {}: {e}",
                            btx.txid
                        ))
                    })?;
                    beef.merge_raw_tx(&raw, merged_bump_idx).map_err(|e| {
                        WalletError::Internal(format!(
                            "Failed to merge pruned caller inputBEEF tx {}: {e}",
                            btx.txid
                        ))
                    })?;
                } else {
                    beef.merge_txid_only(&btx.txid);
                }
            }
        }
    }

    // Merge BEEF for every input's source transaction not already present.
    // Use TrustSelf::No to include full raw_tx + merkle proofs — the remote
    // client's signer needs complete BEEF data (#326 posture; matches TS
    // trustSelf: undefined), strictly scoped to `user_id`.
    let mut known_txids: HashSet<String> = HashSet::new();
    for input in &result.inputs {
        let txid = &input.source_txid;
        if !txid.is_empty() && beef.find_txid(txid).is_none() {
            let tx_beef_bytes = crate::storage::beef::get_valid_beef_for_storage_reader_for_user(
                storage,
                user_id,
                txid,
                TrustSelf::No,
                &known_txids,
            )
            .await
            .map_err(|e| {
                WalletError::Internal(format!("Failed to fetch BEEF for input {txid}: {e}"))
            })?
            .ok_or_else(|| {
                WalletError::Internal(format!(
                    "No BEEF ancestry available for input {txid}: not in the provided \
                             inputBEEF and storage cannot produce its transaction (fail closed \
                             rather than return a partial BEEF)"
                ))
            })?;

            beef.merge_beef_from_binary(&tx_beef_bytes).map_err(|e| {
                WalletError::Internal(format!("Failed to merge BEEF for input {txid}: {e}"))
            })?;

            known_txids.insert(txid.clone());
        }
    }

    // Serialize BEEF into result (only if we have any transactions)
    if beef.txs.is_empty() {
        result.input_beef = None;
    } else {
        let mut buf = Vec::new();
        beef.to_binary(&mut buf).map_err(|e| {
            WalletError::Internal(format!(
                "Failed to serialize merged BEEF ({} txs): {e}",
                beef.txs.len()
            ))
        })?;
        result.input_beef = Some(buf);
    }

    Ok(())
}

/// Parse the caller-provided input BEEF bytes into a `Beef`, if present.
///
/// Returns `Ok(None)` when no BEEF was supplied. Invalid BEEF bytes are a
/// caller error (WERR_INVALID_PARAMETER equivalent), matching TS createAction,
/// which validates `inputBEEF` before resolving inputs against it.
fn parse_input_beef(
    input_beef: Option<&[u8]>,
) -> WalletResult<Option<bsv::transaction::beef::Beef>> {
    use bsv::transaction::beef::{Beef, BEEF_V2};
    match input_beef {
        Some(bytes) if !bytes.is_empty() => {
            let mut beef = Beef::new(BEEF_V2);
            beef.merge_beef_from_binary(bytes)
                .map_err(|e| WalletError::InvalidParameter {
                    parameter: "inputBEEF".to_string(),
                    must_be: format!("valid BEEF binary: {e}"),
                })?;
            Ok(Some(beef))
        }
        _ => Ok(None),
    }
}

/// Resolve `(satoshis, locking_script_hex)` for a caller-supplied input that is
/// NOT managed by storage, from the caller-provided input BEEF.
///
/// Mirrors the beef branch of TS `resolveInputScript` (createAction.ts): finds
/// the source transaction in the BEEF by txid and reads the referenced output.
/// Returns a WERR_INVALID_PARAMETER-equivalent error if the BEEF is absent,
/// lacks the source transaction (or its raw data), or the outpoint is invalid.
fn resolve_external_input(
    parsed_input_beef: Option<&bsv::transaction::beef::Beef>,
    outpoint: &crate::storage::action_types::StorageOutPoint,
) -> WalletResult<(u64, String)> {
    let beef = parsed_input_beef.ok_or_else(|| WalletError::InvalidParameter {
        parameter: "inputBEEF".to_string(),
        must_be: format!(
            "provided with proof data for unmanaged input {}:{}",
            outpoint.txid, outpoint.vout
        ),
    })?;

    let btx = beef
        .find_txid(&outpoint.txid)
        .ok_or_else(|| WalletError::InvalidParameter {
            parameter: "inputBEEF".to_string(),
            must_be: format!("contain source transaction {}", outpoint.txid),
        })?;

    let tx = btx
        .tx
        .as_ref()
        .ok_or_else(|| WalletError::InvalidParameter {
            parameter: "inputBEEF".to_string(),
            must_be: format!(
                "contain raw transaction data (not txid-only) for {}",
                outpoint.txid
            ),
        })?;

    let out =
        tx.outputs
            .get(outpoint.vout as usize)
            .ok_or_else(|| WalletError::InvalidParameter {
                parameter: format!("{}.{}", outpoint.txid, outpoint.vout),
                must_be: "a valid outpoint".to_string(),
            })?;

    let satoshis = out.satoshis.ok_or_else(|| WalletError::InvalidParameter {
        parameter: format!("{}.{}", outpoint.txid, outpoint.vout),
        must_be: "an output with a satoshis value".to_string(),
    })?;

    Ok((satoshis, out.locking_script.to_hex()))
}

/// Inner function that does all the work within the db transaction.
async fn do_create_action<S: StorageReaderWriter + ?Sized>(
    storage: &S,
    user_id: i64,
    args: &StorageCreateActionArgs,
    change_basket: &OutputBasket,
    trx: &TrxToken,
    now: chrono::NaiveDateTime,
) -> WalletResult<StorageCreateActionResult> {
    let trx_opt = Some(trx);

    // --- Create the Transaction record ---
    let reference = random_bytes_base64(12);
    let new_tx = Transaction {
        created_at: now,
        updated_at: now,
        transaction_id: 0,
        user_id,
        proven_tx_id: None,
        status: TransactionStatus::Unsigned,
        reference: reference.clone(),
        is_outgoing: true,
        satoshis: 0, // Updated after funding
        description: args.description.clone(),
        version: Some(args.version as i32),
        lock_time: Some(i64::from(args.lock_time)),
        txid: None,
        input_beef: args.input_beef.clone(),
        raw_tx: None,
    };
    let transaction_id = storage.insert_transaction(&new_tx, trx_opt).await?;

    // --- Process labels ---
    let mut seen_labels = std::collections::HashSet::new();
    for label in &args.labels {
        if !seen_labels.insert(label.as_str()) {
            continue;
        }
        let tx_label = storage
            .find_or_insert_tx_label(user_id, label, trx_opt)
            .await?;
        storage
            .find_or_insert_tx_label_map(transaction_id, tx_label.tx_label_id, trx_opt)
            .await?;
    }

    // --- Process user inputs ---
    // For each input, validate the referenced output exists and is spendable.
    // Mark as allocated by setting spentBy = transactionId.
    let mut fixed_inputs: Vec<FixedInput> = Vec::new();
    let mut input_records: Vec<StorageCreateTransactionSdkInput> = Vec::new();

    // Parse the caller-provided input BEEF once. Unmanaged (non-storage) inputs
    // are resolved to their real satoshis + locking script against it below,
    // matching TS createAction.ts resolveInputScript. Without this the input's
    // value is undercounted by funding(), over-allocating change and burning the
    // input's excess as miner fee.
    let parsed_input_beef = parse_input_beef(args.input_beef.as_deref())?;

    for (vin, input) in args.inputs.iter().enumerate() {
        // Find the output being spent
        let find_args = FindOutputsArgs {
            partial: OutputPartial {
                user_id: Some(user_id),
                txid: Some(input.outpoint.txid.clone()),
                vout: Some(input.outpoint.vout as i32),
                ..Default::default()
            },
            ..Default::default()
        };
        let outputs = storage.find_outputs(&find_args, trx_opt).await?;

        if let Some(output) = outputs.into_iter().next() {
            // Verify spendable
            if !output.spendable {
                return Err(WalletError::InvalidParameter {
                    parameter: format!("inputs[{vin}]"),
                    must_be: format!(
                        "spendable output. output {}:{} is not spendable.",
                        input.outpoint.txid, input.outpoint.vout
                    ),
                });
            }

            // Mark as spent
            let updated = storage
                .mark_inputs_spent(&[output.output_id], transaction_id, user_id, trx_opt)
                .await?;
            if updated != 1 {
                return Err(WalletError::InvalidParameter {
                    parameter: format!("inputs[{vin}]"),
                    must_be: format!(
                        "spendable output. output {}:{} is not spendable.",
                        input.outpoint.txid, input.outpoint.vout
                    ),
                });
            }

            fixed_inputs.push(FixedInput {
                satoshis: output.satoshis as u64,
                unlocking_script_length: input.unlocking_script_length,
            });

            let locking_script_hex = output
                .locking_script
                .as_ref()
                .map(|ls| bytes_to_hex(ls))
                .unwrap_or_default();

            input_records.push(StorageCreateTransactionSdkInput {
                vin: vin as u32,
                source_txid: input.outpoint.txid.clone(),
                source_vout: input.outpoint.vout,
                source_satoshis: output.satoshis as u64,
                source_locking_script: locking_script_hex,
                source_transaction: None,
                unlocking_script_length: input.unlocking_script_length,
                provided_by: if output.provided_by == StorageProvidedBy::Storage {
                    StorageProvidedBy::Storage
                } else {
                    StorageProvidedBy::You
                },
                output_type: output.output_type.clone(),
                spending_description: output.spending_description.clone(),
                derivation_prefix: output.derivation_prefix.clone(),
                derivation_suffix: output.derivation_suffix.clone(),
                sender_identity_key: output.sender_identity_key.clone(),
            });
        } else {
            // User-provided input not managed by storage: resolve its real
            // satoshis and locking script from the caller-provided input BEEF.
            // Matches TS resolveInputScript (createAction.ts) — leaving these at
            // 0/empty would undercount funding() and burn the excess as fee.
            let (source_satoshis, source_locking_script) =
                resolve_external_input(parsed_input_beef.as_ref(), &input.outpoint)?;

            fixed_inputs.push(FixedInput {
                satoshis: source_satoshis,
                unlocking_script_length: input.unlocking_script_length,
            });

            input_records.push(StorageCreateTransactionSdkInput {
                vin: vin as u32,
                source_txid: input.outpoint.txid.clone(),
                source_vout: input.outpoint.vout,
                source_satoshis,
                source_locking_script,
                source_transaction: None,
                unlocking_script_length: input.unlocking_script_length,
                provided_by: StorageProvidedBy::You,
                output_type: "custom".to_string(),
                spending_description: None,
                derivation_prefix: None,
                derivation_suffix: None,
                sender_identity_key: None,
            });
        }
    }

    // --- Build fixed outputs for change generation ---
    let fixed_outputs: Vec<FixedOutput> = args
        .outputs
        .iter()
        .map(|o| {
            let script_bytes = hex_to_bytes(&o.locking_script);
            FixedOutput {
                satoshis: o.satoshis,
                locking_script_length: script_bytes.len(),
            }
        })
        .collect();

    // Claim the planned funding inputs. A short row count means a competing
    // writer took one first; abort so the enclosing transaction rolls back and
    // the caller retries against fresh state. This mirrors the Go reference,
    // which surfaces ErrUTXOContention rather than replanning in place.

    // --- Query available change UTXOs ---
    // Find spendable outputs in the default basket, ordered by satoshis ASC.
    // Note: we do NOT filter by change=true here. The TS implementation's
    // countChangeInputs and allocateChangeInput query by (userId, spendable,
    // basketId) without a change flag. Filtering on change=true would exclude
    // legitimately spendable outputs that entered the wallet via
    // internalizeAction with BasketInsertion into the default basket.
    //
    // Restrict candidates to change whose PARENT transaction is in a
    // broadcastable/confirmed status — mirroring TS allocateChangeInput
    // (StorageKnex.ts:1304-1315):
    //   status = ['completed', 'unproven']; if (!excludeSending) status.push('sending')
    // where excludeSending = !vargs.isDelayed.
    // Without this join, unbroadcast `nosend` change (which processAction marks
    // spendable=true while the parent tx sits in `nosend`) would be allocatable
    // into an immediate send, producing invalid/unbroadcastable input chains.
    let mut change_tx_status = vec![TransactionStatus::Completed, TransactionStatus::Unproven];
    if args.is_delayed {
        change_tx_status.push(TransactionStatus::Sending);
    }
    let change_find_args = FindOutputsArgs {
        partial: OutputPartial {
            user_id: Some(user_id),
            basket_id: Some(change_basket.basket_id),
            spendable: Some(true),
            ..Default::default()
        },
        tx_status: Some(change_tx_status),
        for_update: true,
        ..Default::default()
    };
    let mut available_change_outputs = storage.find_outputs(&change_find_args, trx_opt).await?;
    // `spendable = true` is the availability gate, matching the TS reference
    // (the find_outputs query above already filters on it).
    //
    // The original reason given for not also filtering `spent_by IS NULL` —
    // that a released output kept `spent_by = 0` because `OutputPartial` could
    // not express NULL — no longer holds: `update.rs` maps a written 0 back to
    // NULL. The filter stays off because `spendable` is the gate TS uses, not
    // because the column is untrustworthy.
    //
    // Sort by satoshis ascending (prefer smaller)
    available_change_outputs.sort_by_key(|a| a.satoshis);

    let available_change: Vec<AvailableChange> = available_change_outputs
        .iter()
        .map(|o| AvailableChange {
            output_id: o.output_id,
            satoshis: o.satoshis as u64,
            spendable: true,
        })
        .collect();

    // --- Validate caller-supplied noSendChange (BRC-100 noSend chaining) ---
    // These are change outputs of earlier noSend actions in the same batch:
    // their parent transactions sit in `nosend` status, so the availability
    // query above excludes them, and the caller naming them in
    // options.noSendChange is what re-admits them — allocated before any
    // basket change. Ported from TS validateNoSendChange (createAction.ts).
    let no_send_change_in: Vec<Output> = if args.is_no_send {
        let mut rows: Vec<Output> = Vec::new();
        for op in &args.options.no_send_change {
            let found = storage
                .find_outputs(
                    &FindOutputsArgs {
                        partial: OutputPartial {
                            user_id: Some(user_id),
                            txid: Some(op.txid.clone()),
                            vout: Some(op.vout as i32),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    trx_opt,
                )
                .await?;
            let invalid = || WalletError::InvalidParameter {
                parameter: "noSendChange outpoint".to_string(),
                must_be: "valid".to_string(),
            };
            let output = crate::storage::verify_one_or_none(found)?.ok_or_else(invalid)?;
            if output.provided_by != StorageProvidedBy::Storage
                || output.purpose != "change"
                || !output.spendable
                || output.spent_by.is_some()
                || output.satoshis <= 0
                || output.basket_id != Some(change_basket.basket_id)
            {
                return Err(invalid());
            }
            if rows.iter().any(|o| o.output_id == output.output_id) {
                return Err(WalletError::InvalidParameter {
                    parameter: "noSendChange outpoint".to_string(),
                    must_be: "unique. Duplicates are not allowed.".to_string(),
                });
            }
            rows.push(output);
        }
        rows
    } else {
        vec![]
    };
    let no_send_change_available: Vec<AvailableChange> = no_send_change_in
        .iter()
        .map(|o| AvailableChange {
            output_id: o.output_id,
            satoshis: o.satoshis as u64,
            spendable: true,
        })
        .collect();

    // --- Generate change ---
    let fee_model = default_fee_model();
    let target_net_count =
        change_basket.number_of_desired_utxos as i64 - available_change.len() as i64;

    let change_args = GenerateChangeSdkArgs {
        fixed_inputs: fixed_inputs.clone(),
        fixed_outputs: fixed_outputs.clone(),
        fee_model,
        change_initial_satoshis: std::cmp::max(1, change_basket.minimum_desired_utxo_value as u64),
        change_first_satoshis: std::cmp::max(
            1,
            (change_basket.minimum_desired_utxo_value as u64) / 4,
        ),
        change_locking_script_length: 25,
        change_unlocking_script_length: 107,
        target_net_count: Some(target_net_count),
    };

    let change_result = generate_change_sdk_with_no_send(
        &change_args,
        &no_send_change_available,
        &available_change,
    )?;

    // Deduplicate before constructing the SQL IN list and expected count.
    let claimed_output_ids: BTreeSet<i64> = change_result
        .allocated_change_inputs
        .iter()
        .map(|allocated| allocated.output_id)
        .collect();
    let claimed_output_ids: Vec<i64> = claimed_output_ids.into_iter().collect();
    let updated = storage
        .mark_inputs_spent(&claimed_output_ids, transaction_id, user_id, trx_opt)
        .await?;

    if updated != claimed_output_ids.len() as i64 {
        return Err(WalletError::InvalidOperation(format!(
            "utxo contention: {} of {} planned funding inputs were claimed by another \
             transaction; retry createAction",
            claimed_output_ids.len() as i64 - updated,
            claimed_output_ids.len()
        )));
    }
    let allocated_outputs: Vec<Output> = change_result
        .allocated_change_inputs
        .iter()
        .filter_map(|allocated| {
            available_change_outputs
                .iter()
                .chain(no_send_change_in.iter())
                .find(|output| output.output_id == allocated.output_id)
                .cloned()
        })
        .collect();

    // --- Generate derivation prefix for this transaction ---
    let derivation_prefix = random_bytes_base64(16);

    // --- Build every new output, then assign vouts, then persist ---
    //
    // Outputs are built before any is written so `randomizeOutputs` can permute
    // the vout values across the whole set — caller outputs and change
    // together. The array itself stays in contract order (caller outputs in
    // their original order, then change), because the signer matches
    // `outputs[i]` to `args.outputs[i]` by position.
    struct PendingOutput {
        row: Output,
        record: StorageCreateTransactionSdkOutput,
        is_change: bool,
    }
    let mut pending: Vec<PendingOutput> = Vec::new();
    let mut vout: u32 = 0;

    for (output_index, output_spec) in args.outputs.iter().enumerate() {
        let script_bytes = hex_to_bytes(&output_spec.locking_script);
        let effective_satoshis = change_result
            .max_possible_satoshis_adjustment
            .as_ref()
            .filter(|adj| adj.fixed_output_index == output_index)
            .map(|adj| adj.satoshis)
            .unwrap_or(output_spec.satoshis);

        // Look up basket if specified
        let basket_id = if let Some(ref basket_name) = output_spec.basket {
            let basket = storage
                .find_or_insert_output_basket(user_id, basket_name, trx_opt)
                .await?;
            Some(basket.basket_id)
        } else {
            None
        };

        let new_output = Output {
            created_at: now,
            updated_at: now,
            output_id: 0,
            user_id,
            transaction_id,
            basket_id,
            spendable: false, // Not spendable until transaction is signed
            change: false,
            output_description: Some(output_spec.output_description.clone()),
            vout: vout as i32,
            satoshis: effective_satoshis as i64,
            provided_by: StorageProvidedBy::You,
            purpose: String::new(),
            output_type: "custom".to_string(),
            txid: None,
            sender_identity_key: None,
            derivation_prefix: None,
            derivation_suffix: None,
            custom_instructions: output_spec.custom_instructions.clone(),
            spent_by: None,
            sequence_number: None,
            spending_description: None,
            script_length: Some(script_bytes.len() as i64),
            script_offset: None,
            locking_script: Some(script_bytes.clone()),
        };
        pending.push(PendingOutput {
            row: new_output,
            record: StorageCreateTransactionSdkOutput {
                vout,
                satoshis: effective_satoshis,
                locking_script: output_spec.locking_script.clone(),
                provided_by: StorageProvidedBy::You,
                purpose: None,
                basket: output_spec.basket.clone(),
                tags: output_spec.tags.clone(),
                output_description: Some(output_spec.output_description.clone()),
                derivation_suffix: None,
                custom_instructions: output_spec.custom_instructions.clone(),
            },
            is_change: false,
        });

        vout += 1;
    }

    // --- Create change output records ---
    for change_output in change_result.change_outputs.iter() {
        let derivation_suffix = random_bytes_base64(16);
        let change_vout = vout;

        let new_output = Output {
            created_at: now,
            updated_at: now,
            output_id: 0,
            user_id,
            transaction_id,
            basket_id: Some(change_basket.basket_id),
            spendable: false, // Not spendable until signed
            change: true,
            output_description: Some(String::new()),
            vout: change_vout as i32,
            satoshis: change_output.satoshis as i64,
            provided_by: StorageProvidedBy::Storage,
            purpose: "change".to_string(),
            output_type: "P2PKH".to_string(),
            txid: None,
            sender_identity_key: None,
            derivation_prefix: Some(derivation_prefix.clone()),
            derivation_suffix: Some(derivation_suffix.clone()),
            custom_instructions: None,
            spent_by: None,
            sequence_number: None,
            spending_description: None,
            script_length: Some(25),
            script_offset: None,
            locking_script: None, // Set when transaction is signed
        };
        pending.push(PendingOutput {
            row: new_output,
            record: StorageCreateTransactionSdkOutput {
                vout: change_vout,
                satoshis: change_output.satoshis,
                locking_script: String::new(), // Computed during signing
                provided_by: StorageProvidedBy::Storage,
                purpose: Some("change".to_string()),
                basket: Some("default".to_string()),
                tags: vec![],
                output_description: Some(String::new()),
                derivation_suffix: Some(derivation_suffix),
                custom_instructions: None,
            },
            is_change: true,
        });

        vout += 1;
    }

    // Assign the vouts, then write. `randomizeOutputs` defaults to true, as in
    // TS; before this the flag was accepted, defaulted, threaded through three
    // layers and never acted on, so change was always the trailing vout — the
    // standing privacy leak the option exists to close.
    if args.options.randomize_outputs.0.unwrap_or(true) && pending.len() > 1 {
        let vouts = randomized_vouts(pending.len(), args.random_vals.as_deref())?;
        for (index, p) in pending.iter_mut().enumerate() {
            p.row.vout = vouts[index] as i32;
            p.record.vout = vouts[index];
        }
    }

    let mut output_records: Vec<StorageCreateTransactionSdkOutput> =
        Vec::with_capacity(pending.len());
    let mut change_vouts: Vec<u32> = Vec::new();
    for p in pending {
        let output_id = storage.insert_output(&p.row, trx_opt).await?;
        let mut seen_tags = std::collections::HashSet::new();
        for tag_name in &p.record.tags {
            if !seen_tags.insert(tag_name.as_str()) {
                continue;
            }
            let tag = storage
                .find_or_insert_output_tag(user_id, tag_name, trx_opt)
                .await?;
            storage
                .find_or_insert_output_tag_map(output_id, tag.output_tag_id, trx_opt)
                .await?;
        }
        if p.is_change {
            change_vouts.push(p.record.vout);
        }
        output_records.push(p.record);
    }

    // --- Build change input records ---
    // Batch-fetch source transactions for all allocated change outputs in chunks
    // instead of issuing N+1 queries, propagating any database error.
    let mut source_tx_by_txid: std::collections::HashMap<String, Option<Vec<u8>>> =
        std::collections::HashMap::new();
    let mut unique_src_txids: Vec<String> = Vec::new();
    let mut seen_src_txids = std::collections::HashSet::new();
    for alloc_output in &allocated_outputs {
        if let Some(ref src_txid) = alloc_output.txid {
            if seen_src_txids.insert(src_txid.as_str()) {
                unique_src_txids.push(src_txid.clone());
            }
        }
    }
    for chunk in unique_src_txids.chunks(500) {
        let find_args = FindTransactionsArgs {
            partial: TransactionPartial {
                user_id: Some(user_id),
                ..Default::default()
            },
            txids: Some(chunk.to_vec()),
            no_raw_tx: false,
            ..Default::default()
        };
        let txs = storage.find_transactions(&find_args, trx_opt).await?;
        for tx_record in txs {
            if let Some(txid) = tx_record.txid {
                source_tx_by_txid.entry(txid).or_insert(tx_record.raw_tx);
            }
        }
    }

    let change_unlock_len = 107usize;
    for (change_vin, alloc_output) in (input_records.len() as u32..).zip(allocated_outputs.iter()) {
        // Look up raw_tx for this change input's source transaction.
        // The signer needs sourceTransaction for signing (isSignAction path).
        // We also extract the locking script from raw_tx if it's not stored
        // on the output record (it's typically NULL until processAction).
        let source_transaction = alloc_output
            .txid
            .as_ref()
            .and_then(|txid| source_tx_by_txid.get(txid))
            .and_then(|raw| raw.clone());
        let locking_script_from_raw = if alloc_output.locking_script.is_none() {
            source_transaction.as_ref().and_then(|raw| {
                use std::io::Cursor;
                let mut cursor = Cursor::new(raw);
                bsv::transaction::transaction::Transaction::from_binary(&mut cursor)
                    .ok()
                    .and_then(|parsed_tx| {
                        parsed_tx
                            .outputs
                            .get(alloc_output.vout as usize)
                            .map(|out| bytes_to_hex(&out.locking_script.to_binary()))
                    })
            })
        } else {
            None
        };

        // Use locking script from output record if available, otherwise from raw_tx
        let locking_script_hex = alloc_output
            .locking_script
            .as_ref()
            .map(|ls| bytes_to_hex(ls))
            .or(locking_script_from_raw)
            .unwrap_or_default();

        input_records.push(StorageCreateTransactionSdkInput {
            vin: change_vin,
            source_txid: alloc_output.txid.clone().unwrap_or_default(),
            source_vout: alloc_output.vout as u32,
            source_satoshis: alloc_output.satoshis as u64,
            source_locking_script: locking_script_hex,
            source_transaction,
            unlocking_script_length: change_unlock_len,
            provided_by: StorageProvidedBy::Storage,
            output_type: alloc_output.output_type.clone(),
            spending_description: None,
            derivation_prefix: alloc_output.derivation_prefix.clone(),
            derivation_suffix: alloc_output.derivation_suffix.clone(),
            sender_identity_key: alloc_output.sender_identity_key.clone(),
        });
    }

    // --- Update transaction satoshis ---
    // satoshis = change outputs gained - change inputs spent
    let change_out_sats: i64 = change_result
        .change_outputs
        .iter()
        .map(|o| o.satoshis as i64)
        .sum();
    let change_in_sats: i64 = change_result
        .allocated_change_inputs
        .iter()
        .map(|i| i.satoshis as i64)
        .sum();
    let satoshis = change_out_sats - change_in_sats;

    let tx_update = crate::storage::find_args::TransactionPartial {
        is_outgoing: Some(true),
        satoshis: Some(satoshis),
        ..Default::default()
    };
    storage
        .update_transaction(transaction_id, &tx_update, trx_opt)
        .await?;

    // --- Build result ---
    // Note: input_beef is passed through here; the outer storage_create_action
    // function merges allocated change BEEFs before returning.
    let no_send_change_output_vouts = if args.is_no_send {
        Some(change_vouts)
    } else {
        None
    };

    Ok(StorageCreateActionResult {
        reference,
        version: args.version,
        lock_time: args.lock_time,
        inputs: input_records,
        outputs: output_records,
        derivation_prefix,
        input_beef: args.input_beef.clone(),
        no_send_change_output_vouts,
    })
}

#[cfg(test)]
#[cfg(feature = "sqlite")]
mod tests {
    use super::*;
    use crate::storage::action_types::{StorageCreateActionOptions, StorageCreateActionOutput};
    use crate::storage::find_args::{
        FindOutputsArgs, FindTransactionsArgs, OutputPartial, TransactionPartial,
    };
    use crate::storage::sqlx_impl::SqliteStorage;
    use crate::storage::traits::provider::StorageProvider;
    use crate::storage::traits::reader::StorageReader;
    use crate::storage::traits::reader_writer::StorageReaderWriter;
    use crate::storage::StorageConfig;
    use crate::types::Chain;

    /// Set up test storage with a user, default basket, and some UTXOs.
    async fn setup_test_storage() -> (SqliteStorage, i64, i64) {
        let config = StorageConfig {
            url: "sqlite::memory:".to_string(),
            ..Default::default()
        };
        let storage = SqliteStorage::new_sqlite(config, Chain::Test)
            .await
            .expect("create storage");
        storage.migrate_database().await.expect("migrate");
        storage.make_available().await.expect("make available");

        // Create a user
        let (user, _) = storage
            .find_or_insert_user("test_identity_key", None)
            .await
            .expect("create user");
        let user_id = user.user_id;

        // Create a default basket (uses default values: 0 desired UTXOs, 0 min value)
        let basket = storage
            .find_or_insert_output_basket(user_id, "default", None)
            .await
            .expect("create basket");

        // Create some spendable change UTXOs
        let now = Utc::now().naive_utc();

        // First, create a source transaction for these UTXOs
        let source_tx = Transaction {
            created_at: now,
            updated_at: now,
            transaction_id: 0,
            user_id,
            proven_tx_id: None,
            status: TransactionStatus::Completed,
            reference: "source_ref".to_string(),
            is_outgoing: false,
            satoshis: 100_000,
            description: "source tx".to_string(),
            version: Some(1),
            lock_time: Some(0),
            txid: Some(
                "aaaa1111bbbb2222cccc3333dddd4444aaaa1111bbbb2222cccc3333dddd4444".to_string(),
            ),
            input_beef: None,
            raw_tx: None,
        };
        let source_tx_id = storage
            .insert_transaction(&source_tx, None)
            .await
            .expect("insert source tx");

        // Create UTXOs in default basket
        for i in 0..3 {
            let output = Output {
                created_at: now,
                updated_at: now,
                output_id: 0,
                user_id,
                transaction_id: source_tx_id,
                basket_id: Some(basket.basket_id),
                spendable: true,
                change: true,
                output_description: Some(format!("change utxo {i}")),
                vout: i,
                satoshis: 10_000 + (i as i64 * 5_000),
                provided_by: StorageProvidedBy::Storage,
                purpose: "change".to_string(),
                output_type: "P2PKH".to_string(),
                txid: Some(
                    "aaaa1111bbbb2222cccc3333dddd4444aaaa1111bbbb2222cccc3333dddd4444".to_string(),
                ),
                sender_identity_key: None,
                derivation_prefix: Some("testprefix".to_string()),
                derivation_suffix: Some(format!("suffix{i}")),
                custom_instructions: None,
                spent_by: None,
                sequence_number: None,
                spending_description: None,
                script_length: Some(25),
                script_offset: None,
                locking_script: Some(vec![
                    0x76, 0xa9, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x88, 0xac,
                ]),
            };
            storage
                .insert_output(&output, None)
                .await
                .expect("insert utxo");
        }

        (storage, user_id, basket.basket_id)
    }

    #[tokio::test]
    async fn test_create_action_basic() {
        let (storage, user_id, _basket_id) = setup_test_storage().await;

        let args = StorageCreateActionArgs {
            description: "test payment".to_string(),
            inputs: vec![],
            outputs: vec![StorageCreateActionOutput {
                locking_script: "76a91400000000000000000000000000000000000000008ac".to_string(),
                satoshis: 5_000,
                output_description: "payment output".to_string(),
                basket: None,
                custom_instructions: None,
                tags: vec![],
            }],
            lock_time: 0,
            version: 1,
            labels: vec!["test-label".to_string()],
            options: StorageCreateActionOptions::default(),
            input_beef: None,
            is_new_tx: true,
            is_sign_action: false,
            is_no_send: false,
            is_delayed: false,
            is_send_with: false,
            is_remix_change: false,
            is_test_werr_review_actions: None,
            include_all_source_transactions: false,
            random_vals: None,
        };

        let result = storage_create_action(&storage, user_id, &args, None)
            .await
            .expect("create_action should succeed");

        // Verify reference is set
        assert!(!result.reference.is_empty());

        // Verify version and lock_time
        assert_eq!(result.version, 1);
        assert_eq!(result.lock_time, 0);

        // Verify outputs include user output + change outputs
        assert!(!result.outputs.is_empty());
        assert_eq!(result.outputs[0].satoshis, 5_000);

        // Verify derivation_prefix is set
        assert!(!result.derivation_prefix.is_empty());
    }

    #[tokio::test]
    async fn test_create_action_creates_transaction_record() {
        let (storage, user_id, _basket_id) = setup_test_storage().await;

        let args = StorageCreateActionArgs {
            description: "tx record test".to_string(),
            inputs: vec![],
            outputs: vec![StorageCreateActionOutput {
                locking_script: "76a91400000000000000000000000000000000000000008ac".to_string(),
                satoshis: 1_000,
                output_description: "small payment".to_string(),
                basket: None,
                custom_instructions: None,
                tags: vec![],
            }],
            lock_time: 0,
            version: 1,
            labels: vec![],
            options: StorageCreateActionOptions::default(),
            input_beef: None,
            is_new_tx: true,
            is_sign_action: false,
            is_no_send: false,
            is_delayed: false,
            is_send_with: false,
            is_remix_change: false,
            is_test_werr_review_actions: None,
            include_all_source_transactions: false,
            random_vals: None,
        };

        let result = storage_create_action(&storage, user_id, &args, None)
            .await
            .expect("create_action should succeed");

        // Verify Transaction record was created with correct status
        let find_tx = FindTransactionsArgs {
            partial: TransactionPartial {
                user_id: Some(user_id),
                reference: Some(result.reference.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let txs = storage
            .find_transactions(&find_tx, None)
            .await
            .expect("find transactions");
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].status, TransactionStatus::Unsigned);
        assert!(txs[0].is_outgoing);
    }

    #[tokio::test]
    async fn test_create_action_creates_output_records() {
        let (storage, user_id, _basket_id) = setup_test_storage().await;

        let args = StorageCreateActionArgs {
            description: "output record test".to_string(),
            inputs: vec![],
            outputs: vec![StorageCreateActionOutput {
                locking_script: "76a91400000000000000000000000000000000000000008ac".to_string(),
                satoshis: 2_000,
                output_description: "test output".to_string(),
                basket: None,
                custom_instructions: None,
                tags: vec![],
            }],
            lock_time: 0,
            version: 1,
            labels: vec![],
            options: StorageCreateActionOptions::default(),
            input_beef: None,
            is_new_tx: true,
            is_sign_action: false,
            is_no_send: false,
            is_delayed: false,
            is_send_with: false,
            is_remix_change: false,
            is_test_werr_review_actions: None,
            include_all_source_transactions: false,
            random_vals: None,
        };

        let result = storage_create_action(&storage, user_id, &args, None)
            .await
            .expect("create_action should succeed");

        // Find the transaction to get its ID
        let find_tx = FindTransactionsArgs {
            partial: TransactionPartial {
                user_id: Some(user_id),
                reference: Some(result.reference.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let txs = storage
            .find_transactions(&find_tx, None)
            .await
            .expect("find transactions");
        let tx_id = txs[0].transaction_id;

        // Find outputs for this transaction
        let find_outputs = FindOutputsArgs {
            partial: OutputPartial {
                user_id: Some(user_id),
                transaction_id: Some(tx_id),
                ..Default::default()
            },
            ..Default::default()
        };
        let outputs = storage
            .find_outputs(&find_outputs, None)
            .await
            .expect("find outputs");

        // Should have user output + change outputs
        assert!(!outputs.is_empty(), "should have at least 1 output");
        // The caller's output is identified by not being change: its vout is
        // whatever the `randomizeOutputs` permutation assigned, so looking it
        // up by vout 0 would only hold while outputs were numbered in build
        // order.
        let user_output = outputs
            .iter()
            .find(|o| !o.change)
            .expect("the caller's output");
        assert_eq!(user_output.satoshis, 2_000);
    }

    /// `randomizeOutputs` is on by default and actually moves the vouts.
    ///
    /// Change used to be the trailing vout on every action, which tells an
    /// observer exactly which output is the payment.
    #[tokio::test]
    async fn create_action_randomizes_vouts_by_default() {
        let mut change_was_not_last = false;

        // The permutation is random; over 20 actions on a 2-output shape the
        // chance of never once moving change off the end is 2^-20.
        for _ in 0..20 {
            let (storage, user_id, _basket_id) = setup_test_storage().await;
            let args = StorageCreateActionArgs {
                description: "randomize test".to_string(),
                inputs: vec![],
                outputs: vec![StorageCreateActionOutput {
                    locking_script: "76a914000000000000000000000000000000000000000088ac"
                        .to_string(),
                    satoshis: 2_000,
                    output_description: "payment".to_string(),
                    basket: None,
                    custom_instructions: None,
                    tags: vec![],
                }],
                lock_time: 0,
                version: 1,
                labels: vec![],
                options: StorageCreateActionOptions::default(),
                input_beef: None,
                is_new_tx: true,
                is_sign_action: false,
                is_no_send: false,
                is_delayed: false,
                is_send_with: false,
                is_remix_change: false,
                is_test_werr_review_actions: None,
                include_all_source_transactions: false,
                random_vals: None,
            };
            let result = storage_create_action(&storage, user_id, &args, None)
                .await
                .expect("create action");
            if result.outputs.len() < 2 {
                continue;
            }
            let change_vout = result
                .outputs
                .iter()
                .find(|o| o.purpose.as_deref() == Some("change"))
                .expect("a change output")
                .vout;
            let max_vout = result.outputs.iter().map(|o| o.vout).max().unwrap();
            if change_vout != max_vout {
                change_was_not_last = true;
                break;
            }
        }

        assert!(
            change_was_not_last,
            "change landed on the last vout in all 20 actions -- vouts are not being randomized"
        );
    }

    #[test]
    fn randomized_vouts_is_always_a_permutation() {
        for len in 1..12usize {
            let vouts = randomized_vouts(len, None).unwrap();
            let mut sorted = vouts.clone();
            sorted.sort_unstable();
            assert_eq!(
                sorted,
                (0..len as u32).collect::<Vec<_>>(),
                "every vout must appear exactly once (len={len}, got {vouts:?})"
            );
        }
    }

    /// Cross-implementation pin: the expected values are the output of the
    /// verbatim TS `randomizeOutputVouts` (ts-stack wallet-toolbox 2.10.2,
    /// `storage/methods/actionPlanning.ts`) run under node on the same inputs.
    /// A divergence here means the two wallets would assign different vouts to
    /// the same action.
    #[test]
    fn randomized_vouts_matches_the_ts_shuffle() {
        assert_eq!(randomized_vouts(4, Some(&[0.0])).unwrap(), vec![1, 2, 3, 0]);
        assert_eq!(
            randomized_vouts(6, Some(&[0.999_999])).unwrap(),
            vec![0, 1, 2, 3, 4, 5],
            "a value just under 1 always selects current-1, so every swap is a no-op"
        );
        assert_eq!(
            randomized_vouts(5, Some(&[0.5])).unwrap(),
            vec![0, 3, 1, 4, 2]
        );
        assert_eq!(
            randomized_vouts(3, Some(&[0.1, 0.9])).unwrap(),
            vec![2, 1, 0],
            "supplied values cycle rather than being consumed"
        );
    }

    #[test]
    fn randomized_vouts_rejects_injected_values_outside_the_entropy_range() {
        let err = randomized_vouts(2, Some(&[1.0])).unwrap_err();
        assert!(matches!(
            err,
            WalletError::InvalidParameter { parameter, must_be }
                if parameter == "randomVals" && must_be.contains("[0, 1)")
        ));
    }

    #[tokio::test]
    async fn test_create_action_allocates_utxos() {
        let (storage, user_id, basket_id) = setup_test_storage().await;

        let args = StorageCreateActionArgs {
            description: "utxo allocation test".to_string(),
            inputs: vec![],
            outputs: vec![StorageCreateActionOutput {
                locking_script: "76a91400000000000000000000000000000000000000008ac".to_string(),
                satoshis: 3_000,
                output_description: "allocation test".to_string(),
                basket: None,
                custom_instructions: None,
                tags: vec![],
            }],
            lock_time: 0,
            version: 1,
            labels: vec![],
            options: StorageCreateActionOptions::default(),
            input_beef: None,
            is_new_tx: true,
            is_sign_action: false,
            is_no_send: false,
            is_delayed: false,
            is_send_with: false,
            is_remix_change: false,
            is_test_werr_review_actions: None,
            include_all_source_transactions: false,
            random_vals: None,
        };

        let _result = storage_create_action(&storage, user_id, &args, None)
            .await
            .expect("create_action should succeed");

        // Verify UTXO allocation: at least one change UTXO should now have spentBy set
        let find_change = FindOutputsArgs {
            partial: OutputPartial {
                user_id: Some(user_id),
                basket_id: Some(basket_id),
                change: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };
        let change_outputs = storage
            .find_outputs(&find_change, None)
            .await
            .expect("find change outputs");

        // At least one should be spent (has spentBy set)
        let spent_count = change_outputs
            .iter()
            .filter(|o| o.spent_by.is_some())
            .count();
        assert!(
            spent_count > 0,
            "at least one change UTXO should be allocated (spentBy set)"
        );
    }

    #[tokio::test]
    async fn restored_change_with_stale_spent_by_remains_spendable() {
        let (storage, user_id, basket_id) = setup_test_storage().await;
        let now = Utc::now().naive_utc();
        let failed_transaction_id = storage
            .insert_transaction(
                &Transaction {
                    created_at: now,
                    updated_at: now,
                    transaction_id: 0,
                    user_id,
                    proven_tx_id: None,
                    status: TransactionStatus::Failed,
                    reference: "f1_failed_spender".to_string(),
                    is_outgoing: true,
                    satoshis: 0,
                    description: "failed transaction whose inputs were restored".to_string(),
                    version: Some(1),
                    lock_time: Some(0),
                    txid: None,
                    input_beef: None,
                    raw_tx: None,
                },
                None,
            )
            .await
            .expect("insert failed spending transaction");

        let change_outputs = storage
            .find_outputs(
                &FindOutputsArgs {
                    partial: OutputPartial {
                        user_id: Some(user_id),
                        basket_id: Some(basket_id),
                        change: Some(true),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("find seeded change outputs");
        assert!(!change_outputs.is_empty());

        for output in &change_outputs {
            storage
                .update_output(
                    output.output_id,
                    &OutputPartial {
                        spendable: Some(true),
                        spent_by: Some(failed_transaction_id),
                        ..Default::default()
                    },
                    None,
                )
                .await
                .expect("reproduce stale signer release state");
        }

        let args = StorageCreateActionArgs {
            description: "F1 restored-change regression".to_string(),
            inputs: vec![],
            outputs: vec![StorageCreateActionOutput {
                locking_script: "76a91400000000000000000000000000000000000000008ac".to_string(),
                satoshis: 3_000,
                output_description: "payment from restored change".to_string(),
                basket: None,
                custom_instructions: None,
                tags: vec![],
            }],
            lock_time: 0,
            version: 1,
            labels: vec![],
            options: StorageCreateActionOptions::default(),
            input_beef: None,
            is_new_tx: true,
            is_sign_action: false,
            is_no_send: false,
            is_delayed: false,
            is_send_with: false,
            is_remix_change: false,
            is_test_werr_review_actions: None,
            include_all_source_transactions: false,
            random_vals: None,
        };

        storage_create_action(&storage, user_id, &args, None)
            .await
            .expect("restored change must remain legitimately spendable");
    }

    #[tokio::test]
    async fn short_funding_claim_rolls_back_every_partial_claim() {
        let (storage, user_id, _basket_id) = setup_test_storage().await;
        let outputs_before = storage
            .find_outputs(
                &FindOutputsArgs {
                    partial: OutputPartial {
                        user_id: Some(user_id),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("find seeded outputs");
        let candidate = outputs_before
            .iter()
            .min_by_key(|output| output.satoshis)
            .expect("seeded candidate");
        let transactions_before = storage
            .find_transactions(
                &FindTransactionsArgs {
                    partial: TransactionPartial {
                        user_id: Some(user_id),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("find seeded transactions");
        let failed_transaction_id = transactions_before
            .iter()
            .map(|transaction| transaction.transaction_id)
            .max()
            .expect("seeded source transaction")
            + 1;

        sqlx::query("CREATE TABLE claim_gate (armed INTEGER NOT NULL)")
            .execute(&storage.write_pool)
            .await
            .expect("create one-shot claim gate");
        sqlx::query("INSERT INTO claim_gate (armed) VALUES (1)")
            .execute(&storage.write_pool)
            .await
            .expect("arm claim gate");
        sqlx::query(&format!(
            "CREATE TRIGGER skip_first_funding_claim BEFORE UPDATE OF spentBy ON outputs \
             WHEN OLD.outputId = {} AND NEW.spentBy IS NOT NULL \
             AND (SELECT armed FROM claim_gate) = 1 \
             BEGIN \
               UPDATE claim_gate SET armed = 0; \
               SELECT RAISE(IGNORE); \
             END",
            candidate.output_id
        ))
        .execute(&storage.write_pool)
        .await
        .expect("install one-shot partial-claim trigger");

        let args = StorageCreateActionArgs {
            description: "partial claim rollback regression".to_string(),
            inputs: vec![],
            outputs: vec![StorageCreateActionOutput {
                locking_script: "76a91400000000000000000000000000000000000000008ac".to_string(),
                satoshis: 22_000,
                output_description: "payment requiring multiple inputs".to_string(),
                basket: None,
                custom_instructions: None,
                tags: vec![],
            }],
            lock_time: 0,
            version: 1,
            labels: vec![],
            options: StorageCreateActionOptions::default(),
            input_beef: None,
            is_new_tx: true,
            is_sign_action: false,
            is_no_send: false,
            is_delayed: false,
            is_send_with: false,
            is_remix_change: false,
            is_test_werr_review_actions: None,
            include_all_source_transactions: false,
            random_vals: None,
        };
        let err = storage_create_action(&storage, user_id, &args, None)
            .await
            .expect_err("a short funding claim must abort createAction");
        assert!(matches!(
            err,
            WalletError::InvalidOperation(message) if message.starts_with("utxo contention:")
        ));

        let transactions_after = storage
            .find_transactions(
                &FindTransactionsArgs {
                    partial: TransactionPartial {
                        user_id: Some(user_id),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("find transactions after contention");
        assert_eq!(transactions_after.len(), transactions_before.len());
        assert!(
            transactions_after
                .iter()
                .all(|transaction| transaction.transaction_id != failed_transaction_id),
            "the failed createAction transaction must be rolled back"
        );

        let outputs_after = storage
            .find_outputs(
                &FindOutputsArgs {
                    partial: OutputPartial {
                        user_id: Some(user_id),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("find outputs after contention");
        assert_eq!(outputs_after.len(), outputs_before.len());
        assert!(
            outputs_after
                .iter()
                .all(|output| output.spent_by != Some(failed_transaction_id)),
            "no output may retain the failed transaction's spentBy"
        );
        assert!(
            outputs_after
                .iter()
                .all(|output| output.spendable && output.spent_by.is_none()),
            "rollback must leave every seeded output spendable and unclaimed"
        );
    }

    #[tokio::test]
    async fn caller_supplied_input_rejects_a_short_guarded_claim() {
        let (storage, user_id, _basket_id) = setup_test_storage().await;
        let source_txid = "aaaa1111bbbb2222cccc3333dddd4444aaaa1111bbbb2222cccc3333dddd4444";

        let target = storage
            .find_outputs(
                &FindOutputsArgs {
                    partial: OutputPartial {
                        user_id: Some(user_id),
                        txid: Some(source_txid.to_string()),
                        vout: Some(0),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("find caller-supplied input")
            .into_iter()
            .next()
            .expect("seeded output");

        let now = Utc::now().naive_utc();
        let competing_transaction_id = storage
            .insert_transaction(
                &Transaction {
                    created_at: now,
                    updated_at: now,
                    transaction_id: 0,
                    user_id,
                    proven_tx_id: None,
                    status: TransactionStatus::Unsigned,
                    reference: "caller_input_competitor".to_string(),
                    is_outgoing: true,
                    satoshis: 0,
                    description: "competing caller-input claim".to_string(),
                    version: Some(1),
                    lock_time: Some(0),
                    txid: None,
                    input_beef: None,
                    raw_tx: None,
                },
                None,
            )
            .await
            .expect("insert competing transaction");
        storage
            .update_output(
                target.output_id,
                &OutputPartial {
                    spent_by: Some(competing_transaction_id),
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("record competing claim");

        let args = StorageCreateActionArgs {
            description: "caller-supplied guarded claim".to_string(),
            inputs: vec![crate::storage::action_types::StorageCreateActionInput {
                outpoint: crate::storage::action_types::StorageOutPoint {
                    txid: source_txid.to_string(),
                    vout: 0,
                },
                input_description: "caller input".to_string(),
                unlocking_script_length: 108,
                sequence_number: 0xFFFF_FFFF,
            }],
            outputs: vec![StorageCreateActionOutput {
                locking_script: "76a91400000000000000000000000000000000000000008ac".to_string(),
                satoshis: 1_000,
                output_description: "payment output".to_string(),
                basket: None,
                custom_instructions: None,
                tags: vec![],
            }],
            lock_time: 0,
            version: 1,
            labels: vec![],
            options: StorageCreateActionOptions::default(),
            input_beef: None,
            is_new_tx: true,
            is_sign_action: false,
            is_no_send: false,
            is_delayed: false,
            is_send_with: false,
            is_remix_change: false,
            is_test_werr_review_actions: None,
            include_all_source_transactions: false,
            random_vals: None,
        };

        let err = storage_create_action(&storage, user_id, &args, None)
            .await
            .expect_err("a short caller-input claim must fail");
        assert!(matches!(
            err,
            WalletError::InvalidParameter { parameter, must_be }
                if parameter == "inputs[0]"
                    && must_be
                        == format!(
                            "spendable output. output {source_txid}:0 is not spendable."
                        )
        ));

        let after = storage
            .find_outputs(
                &FindOutputsArgs {
                    partial: OutputPartial {
                        output_id: Some(target.output_id),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("read caller-supplied input after rejection");
        assert_eq!(after[0].spent_by, Some(competing_transaction_id));
    }

    /// Set up storage holding exactly one spendable change UTXO whose parent
    /// transaction is in `parent_status`. Returns (storage, user_id, basket_id,
    /// output_id). Mirrors `setup_test_storage` fixture style but parameterizes
    /// the parent transaction status so we can exercise the change-allocation
    /// status filter.
    async fn setup_change_with_parent_status(
        parent_status: TransactionStatus,
    ) -> (SqliteStorage, i64, i64, i64) {
        let config = StorageConfig {
            url: "sqlite::memory:".to_string(),
            ..Default::default()
        };
        let storage = SqliteStorage::new_sqlite(config, Chain::Test)
            .await
            .expect("create storage");
        storage.migrate_database().await.expect("migrate");
        storage.make_available().await.expect("make available");

        let (user, _) = storage
            .find_or_insert_user("status_filter_identity", None)
            .await
            .expect("create user");
        let user_id = user.user_id;
        let basket = storage
            .find_or_insert_output_basket(user_id, "default", None)
            .await
            .expect("create basket");

        let now = Utc::now().naive_utc();
        let source_tx = Transaction {
            created_at: now,
            updated_at: now,
            transaction_id: 0,
            user_id,
            proven_tx_id: None,
            status: parent_status,
            reference: "parent_status_ref".to_string(),
            is_outgoing: true,
            satoshis: 100_000,
            description: "parent tx".to_string(),
            version: Some(1),
            lock_time: Some(0),
            txid: Some(
                "bbbb1111cccc2222dddd3333eeee4444bbbb1111cccc2222dddd3333eeee4444".to_string(),
            ),
            input_beef: None,
            raw_tx: None,
        };
        let source_tx_id = storage
            .insert_transaction(&source_tx, None)
            .await
            .expect("insert parent tx");

        // Single spendable change UTXO. Note spendable=true even for a `nosend`
        // parent, exactly as processAction marks outputs — the safety must come
        // from the parent-status join, not the spendable flag.
        let output = Output {
            created_at: now,
            updated_at: now,
            output_id: 0,
            user_id,
            transaction_id: source_tx_id,
            basket_id: Some(basket.basket_id),
            spendable: true,
            change: true,
            output_description: Some("status filter utxo".to_string()),
            vout: 0,
            satoshis: 50_000,
            provided_by: StorageProvidedBy::Storage,
            purpose: "change".to_string(),
            output_type: "P2PKH".to_string(),
            txid: Some(
                "bbbb1111cccc2222dddd3333eeee4444bbbb1111cccc2222dddd3333eeee4444".to_string(),
            ),
            sender_identity_key: None,
            derivation_prefix: Some("testprefix".to_string()),
            derivation_suffix: Some("suffix0".to_string()),
            custom_instructions: None,
            spent_by: None,
            sequence_number: None,
            spending_description: None,
            script_length: Some(25),
            script_offset: None,
            locking_script: Some(vec![
                0x76, 0xa9, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x88, 0xac,
            ]),
        };
        let output_id = storage
            .insert_output(&output, None)
            .await
            .expect("insert utxo");

        (storage, user_id, basket.basket_id, output_id)
    }

    /// Change whose parent transaction has not been sent (status `nosend`) must
    /// NOT be allocated into a normal immediate send, and the same change MUST be
    /// allocatable once its parent is broadcast/confirmed. Mirrors TS
    /// allocateChangeInput's `whereIn('t.status', ['completed','unproven',...])`.
    ///
    /// Fails before the fix: the change query filtered on `spendable` only, so the
    /// `nosend` change (marked spendable=true by processAction) was selected and
    /// its `spentBy` was set — a double-spend/invalid-input hazard.
    #[tokio::test]
    async fn test_change_allocation_respects_parent_tx_status() {
        let payment = StorageCreateActionOutput {
            locking_script: "76a91400000000000000000000000000000000000000008ac".to_string(),
            satoshis: 3_000,
            output_description: "payment".to_string(),
            basket: None,
            custom_instructions: None,
            tags: vec![],
        };
        let build_args = |output: StorageCreateActionOutput| StorageCreateActionArgs {
            description: "parent-status allocation test".to_string(),
            inputs: vec![],
            outputs: vec![output],
            lock_time: 0,
            version: 1,
            labels: vec![],
            options: StorageCreateActionOptions::default(),
            input_beef: None,
            is_new_tx: true,
            is_sign_action: false,
            is_no_send: false,
            is_delayed: false,
            is_send_with: false,
            is_remix_change: false,
            is_test_werr_review_actions: None,
            include_all_source_transactions: false,
            random_vals: None,
        };

        // Case 1: parent is `nosend` -> the only change must be unspendable for a
        // new immediate send. With no other funds the action cannot be funded, and
        // critically the nosend change must remain unallocated (spentBy = None).
        let (storage, user_id, _basket_id, output_id) =
            setup_change_with_parent_status(TransactionStatus::Nosend).await;
        let result =
            storage_create_action(&storage, user_id, &build_args(payment.clone()), None).await;
        assert!(
            result.is_err(),
            "createAction must not fund an immediate send from nosend change"
        );
        let after = storage
            .find_outputs(
                &FindOutputsArgs {
                    partial: OutputPartial {
                        output_id: Some(output_id),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("find output");
        assert_eq!(after.len(), 1, "output should still exist");
        assert!(
            after[0].spent_by.is_none(),
            "nosend change must NOT be allocated (spentBy must stay None)"
        );

        // Case 2: parent is `completed` -> the same-shaped change IS allocatable.
        let (storage2, user_id2, _basket_id2, output_id2) =
            setup_change_with_parent_status(TransactionStatus::Completed).await;
        storage_create_action(&storage2, user_id2, &build_args(payment), None)
            .await
            .expect("createAction should fund from confirmed change");
        let after2 = storage2
            .find_outputs(
                &FindOutputsArgs {
                    partial: OutputPartial {
                        output_id: Some(output_id2),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("find output");
        assert_eq!(after2.len(), 1, "output should still exist");
        assert!(
            after2[0].spent_by.is_some(),
            "confirmed change MUST be allocatable (spentBy set)"
        );
    }

    #[tokio::test]
    async fn test_create_action_generates_change_outputs() {
        let (storage, user_id, _basket_id) = setup_test_storage().await;

        let args = StorageCreateActionArgs {
            description: "change output test".to_string(),
            inputs: vec![],
            outputs: vec![StorageCreateActionOutput {
                locking_script: "76a91400000000000000000000000000000000000000008ac".to_string(),
                satoshis: 1_000,
                output_description: "small payment".to_string(),
                basket: None,
                custom_instructions: None,
                tags: vec![],
            }],
            lock_time: 0,
            version: 1,
            labels: vec![],
            options: StorageCreateActionOptions::default(),
            input_beef: None,
            is_new_tx: true,
            is_sign_action: false,
            is_no_send: false,
            is_delayed: false,
            is_send_with: false,
            is_remix_change: false,
            is_test_werr_review_actions: None,
            include_all_source_transactions: false,
            random_vals: None,
        };

        let result = storage_create_action(&storage, user_id, &args, None)
            .await
            .expect("create_action should succeed");

        // Should have change outputs (at least one since the UTXO has more than needed)
        let change_outputs: Vec<_> = result
            .outputs
            .iter()
            .filter(|o| o.purpose.as_deref() == Some("change"))
            .collect();
        assert!(
            !change_outputs.is_empty(),
            "should have at least one change output"
        );
        // Change outputs should have derivation suffixes
        for co in &change_outputs {
            assert!(co.derivation_suffix.is_some());
        }
    }

    /// Build an input BEEF containing a single source transaction whose output
    /// `vout` carries `satoshis` under `locking_script_hex`. Returns the BEEF
    /// bytes and the source transaction's txid (big-endian display hex).
    fn build_external_input_beef(
        vout: usize,
        satoshis: u64,
        locking_script_hex: &str,
    ) -> (Vec<u8>, String) {
        use bsv::script::{LockingScript, UnlockingScript};
        use bsv::transaction::beef::{Beef, BEEF_V2};
        use bsv::transaction::beef_tx::BeefTx;
        use bsv::transaction::{
            Transaction as BsvTransaction, TransactionInput, TransactionOutput,
        };

        let mut tx = BsvTransaction::new();
        tx.version = 1;
        tx.lock_time = 0;
        tx.add_input(TransactionInput {
            source_transaction: None,
            source_txid: Some("b".repeat(64)),
            source_output_index: 0,
            unlocking_script: Some(UnlockingScript::from_binary(&[0x00])),
            sequence: 0xFFFFFFFF,
        })
        .expect("fixture input has a source txid");

        // Pad with earlier outputs so the target lands at `vout`.
        for _ in 0..vout {
            tx.add_output(TransactionOutput {
                satoshis: Some(1),
                locking_script: LockingScript::from_hex(
                    "76a91400112233445566778899aabbccddeeff0011223388ac",
                )
                .unwrap(),
                change: false,
            })
            .expect("padding output has a value");
        }
        tx.add_output(TransactionOutput {
            satoshis: Some(satoshis),
            locking_script: LockingScript::from_hex(locking_script_hex).unwrap(),
            change: false,
        })
        .expect("fixture output has a value");

        let txid = tx.id().expect("compute txid");
        let beef_tx = BeefTx::from_tx(tx, None).expect("create beef tx");
        let mut beef = Beef::new(BEEF_V2);
        beef.txs.push(beef_tx);

        let mut beef_bytes = Vec::new();
        beef.to_binary(&mut beef_bytes).expect("serialize beef");
        (beef_bytes, txid)
    }

    /// An unmanaged (non-storage) caller-supplied input must have its real
    /// satoshis and locking script resolved from the provided input BEEF —
    /// not left at 0/empty, which would undercount funding and burn the
    /// input's excess value as miner fee. Mirrors TS resolveInputScript.
    #[tokio::test]
    async fn test_create_action_resolves_external_input_from_beef() {
        let (storage, user_id, _basket_id) = setup_test_storage().await;

        // A large external input backed by a caller-provided BEEF.
        let external_sats: u64 = 100_000;
        let external_vout: usize = 1;
        let external_script_hex = "76a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac";
        let (beef_bytes, source_txid) =
            build_external_input_beef(external_vout, external_sats, external_script_hex);

        let args = StorageCreateActionArgs {
            description: "external input resolution".to_string(),
            inputs: vec![crate::storage::action_types::StorageCreateActionInput {
                outpoint: crate::storage::action_types::StorageOutPoint {
                    txid: source_txid.clone(),
                    vout: external_vout as u32,
                },
                input_description: "external funding input".to_string(),
                unlocking_script_length: 108,
                sequence_number: 0xFFFFFFFF,
            }],
            // Tiny payment so the external input massively overfunds it: any
            // sane funding must return the excess as change, not burn it.
            outputs: vec![StorageCreateActionOutput {
                locking_script: "76a91400000000000000000000000000000000000000008ac".to_string(),
                satoshis: 1_000,
                output_description: "payment output".to_string(),
                basket: None,
                custom_instructions: None,
                tags: vec![],
            }],
            lock_time: 0,
            version: 1,
            labels: vec![],
            options: StorageCreateActionOptions::default(),
            input_beef: Some(beef_bytes),
            is_new_tx: true,
            is_sign_action: false,
            is_no_send: false,
            is_delayed: false,
            is_send_with: false,
            is_remix_change: false,
            is_test_werr_review_actions: None,
            include_all_source_transactions: false,
            random_vals: None,
        };

        let result = storage_create_action(&storage, user_id, &args, None)
            .await
            .expect("create_action should succeed");

        // The resolved input must carry the real satoshis + locking script
        // from the BEEF (pre-fix this was 0 / empty string).
        let ext = result
            .inputs
            .iter()
            .find(|i| i.source_txid == source_txid)
            .expect("external input present in result");
        assert_eq!(
            ext.source_satoshis, external_sats,
            "external input satoshis must be resolved from BEEF, not 0"
        );
        assert_eq!(
            ext.source_locking_script, external_script_hex,
            "external input locking script must be resolved from BEEF, not empty"
        );

        // Funding must reflect the real input value: with a 100k input and a
        // 1k payment, the ~99k excess is returned as change rather than burned
        // as fee. Pre-fix (input=0) storage would instead allocate small change
        // UTXOs and the total output value would be far below 90k.
        let total_out: u64 = result.outputs.iter().map(|o| o.satoshis).sum();
        assert!(
            total_out > 90_000,
            "expected ~99k returned as change (input value recognized); got total_out={total_out}"
        );
    }
}
