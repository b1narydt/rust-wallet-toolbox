//! Error helper functions for checking action results.
//!
//! Provides helpers that inspect CreateActionResult, SignActionResult, and
//! InternalizeActionResult for unsuccessful outcomes and return descriptive
//! errors. Ports the TS `throwIfAnyUnsuccessful*` pattern.

use bsv::wallet::error::WalletError;
use bsv::wallet::interfaces::{
    ActionResultStatus, CreateActionResult, InternalizeActionResult, ReviewActionResult,
    ReviewActionResultStatus, SendWithResult, SignActionResult,
};
use bsv::wallet::types::OutpointString;

use crate::error::{ReviewActionsError, WalletError as ToolboxWalletError};

/// Check whether a `ReviewActionResultStatus` requires caller review.
///
/// Matches TS `throwIfAnyUnsuccessful*`: `Success` is accepted; `DoubleSpend`,
/// `ServiceError`, and `InvalidTx` require review.
#[must_use]
pub fn review_result_requires_review(status: &ReviewActionResultStatus) -> bool {
    !matches!(status, ReviewActionResultStatus::Success)
}

/// Build a structured `ToolboxWalletError::ReviewActions` if any undelayed
/// broadcast result or `sendWith` result was unsuccessful.
pub fn check_undelayed_review_results(
    not_delayed_results: Option<&[ReviewActionResult]>,
    send_with_results: Option<&[SendWithResult]>,
    txid: Option<String>,
    tx: Option<Vec<u8>>,
    no_send_change: Option<Vec<OutpointString>>,
) -> Result<(), ToolboxWalletError> {
    let review_results = not_delayed_results.unwrap_or(&[]);
    let sw_results = send_with_results.unwrap_or(&[]);

    let has_review_failure = review_results
        .iter()
        .any(|r| review_result_requires_review(&r.status));
    let has_send_failure = sw_results
        .iter()
        .any(|r| matches!(r.status, ActionResultStatus::Failed));

    if has_review_failure || has_send_failure {
        let mut details: Vec<String> = review_results
            .iter()
            .filter(|r| review_result_requires_review(&r.status))
            .map(|r| format!("txid={} status={:?}", r.txid, r.status))
            .collect();
        for swr in sw_results
            .iter()
            .filter(|r| matches!(r.status, ActionResultStatus::Failed))
        {
            details.push(format!("txid={} status={}", swr.txid, swr.status.as_str()));
        }
        return Err(ToolboxWalletError::ReviewActions(Box::new(
            ReviewActionsError {
                message: format!(
                    "Undelayed broadcast results require review: {}",
                    details.join(", ")
                ),
                review_action_results: review_results.to_vec(),
                send_with_results: sw_results.to_vec(),
                txid,
                tx,
                no_send_change: no_send_change.unwrap_or_default(),
            },
        )));
    }

    Ok(())
}

/// Check all `send_with_results` in a `CreateActionResult`.
///
/// `Sending` is a successful durable hand-off to the monitor; `Unproven` is
/// a successful immediate hand-off. Only `Failed` is unsuccessful.
pub fn throw_if_any_unsuccessful_create_actions(r: &CreateActionResult) -> Result<(), WalletError> {
    let failures: Vec<String> = r
        .send_with_results
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|swr| matches!(swr.status, ActionResultStatus::Failed))
        .map(|swr| format!("txid={} status={}", swr.txid, swr.status.as_str()))
        .collect();

    if !failures.is_empty() {
        let toolbox_err = ToolboxWalletError::ReviewActions(Box::new(ReviewActionsError {
            message: format!(
                "createAction had unsuccessful results: {}",
                failures.join(", ")
            ),
            review_action_results: vec![],
            send_with_results: r.send_with_results.clone().unwrap_or_default(),
            txid: r.txid.clone(),
            tx: r.tx.clone(),
            no_send_change: r.no_send_change.clone().unwrap_or_default(),
        }));
        let payload = serde_json::to_string(&toolbox_err.to_wallet_error_object())
            .unwrap_or_else(|_| toolbox_err.to_string());
        return Err(WalletError::ReviewActions(payload));
    }
    Ok(())
}

/// Check all `send_with_results` in a `SignActionResult`.
///
/// `Sending` is a successful durable hand-off to the monitor; `Unproven` is
/// a successful immediate hand-off. Only `Failed` is unsuccessful.
pub fn throw_if_any_unsuccessful_sign_actions(r: &SignActionResult) -> Result<(), WalletError> {
    let failures: Vec<String> = r
        .send_with_results
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|swr| matches!(swr.status, ActionResultStatus::Failed))
        .map(|swr| format!("txid={} status={}", swr.txid, swr.status.as_str()))
        .collect();

    if !failures.is_empty() {
        let toolbox_err = ToolboxWalletError::ReviewActions(Box::new(ReviewActionsError {
            message: format!(
                "signAction had unsuccessful results: {}",
                failures.join(", ")
            ),
            review_action_results: vec![],
            send_with_results: r.send_with_results.clone().unwrap_or_default(),
            txid: r.txid.clone(),
            tx: r.tx.clone(),
            no_send_change: vec![],
        }));
        let payload = serde_json::to_string(&toolbox_err.to_wallet_error_object())
            .unwrap_or_else(|_| toolbox_err.to_string());
        return Err(WalletError::ReviewActions(payload));
    }
    Ok(())
}

/// Check an `InternalizeActionResult` for success.
///
/// If `accepted` is false, returns a structured `WalletError::ReviewActions`.
pub fn throw_if_unsuccessful_internalize_action(
    r: &InternalizeActionResult,
) -> Result<(), WalletError> {
    if !r.accepted {
        let toolbox_err = ToolboxWalletError::ReviewActions(Box::new(ReviewActionsError {
            message: "internalizeAction was not accepted".to_string(),
            review_action_results: vec![],
            send_with_results: vec![],
            txid: None,
            tx: None,
            no_send_change: vec![],
        }));
        let payload = serde_json::to_string(&toolbox_err.to_wallet_error_object())
            .unwrap_or_else(|_| toolbox_err.to_string());
        return Err(WalletError::ReviewActions(payload));
    }
    Ok(())
}
