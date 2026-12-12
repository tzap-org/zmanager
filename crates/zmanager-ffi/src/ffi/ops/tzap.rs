//! TZAP service JSON passthrough endpoints.

use crate::ffi::error::{
    ERROR_INVALID_REQUEST, ERROR_PASSWORD_REQUIRED, ERROR_UNSUPPORTED_FORMAT, bridge_error, existing_archive_path_or_tzap_error, map_tzap_error,
};
#[cfg(test)]
use crate::ffi::types::TzapDocumentPayload;
use crate::ffi::types::{
    BridgeSeverity, TzapAuthCallbackRequest, TzapAuthLoginRequest, TzapAuthLoginResult, TzapAuthStatusRequest, TzapAuthStatusResult, TzapCertEnrollRequest,
    TzapCertificateInventoryRequest, TzapCertificateInventoryResult, TzapDocumentSignRequest, TzapDocumentSignResult, TzapDocumentVerifyRequest,
    TzapDocumentVerifyResult, TzapRecoveryRequest, TzapRecoveryResult, ZmanagerGuiError,
};
use crate::ffi::util::password_ref;
use std::path::Path;

#[allow(non_snake_case)]
pub fn tzapRecovery(request: TzapRecoveryRequest) -> Result<TzapRecoveryResult, ZmanagerGuiError> {
    let archive_path = existing_archive_path_or_tzap_error(request.archive_path).map_err(map_tzap_error)?;
    let archive = Path::new(&archive_path);
    if !zmanager_core::engine::is_tzap_archive_path(archive) {
        return Err(bridge_error(ERROR_UNSUPPORTED_FORMAT, "Archive recovery is available for TZAP archives.", None, BridgeSeverity::Warning, false));
    }
    let password = password_ref(&request.password);
    match request.operation.as_str() {
        "repair" => {
            let output = request
                .output_path
                .filter(|path| !path.trim().is_empty() && !path.contains("://"))
                .ok_or_else(|| invalid_recovery_request("Choose an app-controlled .tzap output path."))?;
            if !Path::new(&output).extension().and_then(|ext| ext.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("tzap")) {
                return Err(invalid_recovery_request("The repaired archive name must end in .tzap."));
            }
            let report = zmanager_core::engine::tzap::repair_tzap(zmanager_core::engine::tzap::TzapRepairRequest {
                archive,
                output: Some(Path::new(&output)),
                password,
                recipient_private_key: None,
                recipient_private_key_bytes_list: None,
                x509_trust: &zmanager_core::engine::tzap::TzapX509TrustOptions { include_official_tzap_root: true, ..Default::default() },
            })
            .map_err(map_tzap_recovery_error)?;
            let output_paths = report.fixed_volumes.into_iter().map(|volume| volume.path.to_string_lossy().into_owned()).collect::<Vec<_>>();
            Ok(TzapRecoveryResult {
                restored_entries: output_paths.len() as u64,
                output_paths,
                skipped_entries: 0,
                already_clean: report.already_clean,
                partial: false,
                warnings: Vec::new(),
            })
        }
        "salvage" => {
            let destination = request
                .destination_path
                .filter(|path| !path.trim().is_empty() && !path.contains("://"))
                .ok_or_else(|| invalid_recovery_request("Choose an app-controlled recovery folder."))?;
            let report =
                zmanager_core::engine::tzap::salvage_tzap_extract(archive, &destination, password, Default::default()).map_err(map_tzap_recovery_error)?;
            if report.failed {
                return Err(bridge_error("damaged_archive", "No readable files could be recovered.", None, BridgeSeverity::Warning, false));
            }
            Ok(TzapRecoveryResult {
                output_paths: vec![destination],
                restored_entries: report.restored_entries as u64,
                skipped_entries: report.skipped_entries as u64,
                already_clean: false,
                partial: report.skipped_entries > 0 || !report.warnings.is_empty(),
                warnings: report.warnings,
            })
        }
        _ => Err(invalid_recovery_request("Recovery operation must be repair or salvage.")),
    }
}

fn invalid_recovery_request(message: &str) -> ZmanagerGuiError {
    bridge_error(ERROR_INVALID_REQUEST, message, None, BridgeSeverity::Warning, false)
}

fn map_tzap_recovery_error(error: zmanager_core::engine::tzap::TzapError) -> ZmanagerGuiError {
    match error {
        zmanager_core::engine::tzap::TzapError::PasswordRequired => bridge_error(
            ERROR_PASSWORD_REQUIRED,
            "TZAP recovery requires the archive password.",
            Some("Enter the archive password to continue recovery.".to_owned()),
            BridgeSeverity::Warning,
            true,
        ),
        error => map_tzap_error(error.to_string()),
    }
}

/// Calls one of `zmanager_tzap_hosted::tzap_service`'s JSON-passthrough
/// functions with `request`, parses its `{"ok": ...}` envelope, and returns
/// the parsed response on success. That crate's own contract stays a loose
/// `serde_json::Value` underneath (defaulted optional fields, not a fixed
/// struct); this is the one place in this crate that still speaks it, so
/// every typed tzap wrapper below can build a small, exact request object
/// and extract only the fields it needs from the response.
fn tzap_call(request: serde_json::Value, raw_fn: impl FnOnce(String) -> String) -> Result<serde_json::Value, ZmanagerGuiError> {
    let response_json = raw_fn(request.to_string());
    let response: serde_json::Value = serde_json::from_str(&response_json).map_err(|error| map_tzap_error(format!("invalid response JSON: {error}")))?;
    if response.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
        let message = response
            .get("message")
            .or_else(|| response.get("error"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("The identity operation failed.")
            .to_owned();
        return Err(map_tzap_error(message));
    }
    Ok(response)
}

fn tzap_response_field(response: &serde_json::Value, field: &str) -> Result<serde_json::Value, ZmanagerGuiError> {
    response.get(field).cloned().ok_or_else(|| map_tzap_error(format!("response missing field: {field}")))
}

fn tzap_response_string(response: &serde_json::Value, field: &str) -> Result<String, ZmanagerGuiError> {
    tzap_response_field(response, field)?.as_str().map(str::to_owned).ok_or_else(|| map_tzap_error(format!("response field is not a string: {field}")))
}

#[allow(non_snake_case)]
pub fn tzapPublicMetadataSummary(archive_path: String) -> String {
    let archive_path = match existing_archive_path_or_tzap_error(archive_path) {
        Ok(path) => path,
        Err(envelope) => return envelope,
    };
    zmanager_tzap_hosted::tzap_service::tzap_public_metadata_summary(&archive_path)
}

/// Bounded display summary: header/trailer metadata plus a footer-only
/// signature status. Never reads archive contents, so it is safe for
/// QuickLook/Spotlight-style surfaces regardless of archive size.
#[allow(non_snake_case)]
pub fn tzapPublicMetadataDisplaySummary(archive_path: String) -> String {
    let archive_path = match existing_archive_path_or_tzap_error(archive_path) {
        Ok(path) => path,
        Err(envelope) => return envelope,
    };
    zmanager_tzap_hosted::tzap_service::tzap_public_metadata_display_summary(&archive_path)
}

#[allow(non_snake_case)]
pub fn verifyTzapX509(archive_path: String, password: Option<String>, trusted_ca_certs: Vec<String>, trusted_system_roots: bool) -> String {
    let archive_path = match existing_archive_path_or_tzap_error(archive_path) {
        Ok(path) => path,
        Err(envelope) => return envelope,
    };
    zmanager_tzap_hosted::tzap_service::verify_tzap_x509(&archive_path, password_ref(&password), &trusted_ca_certs, trusted_system_roots)
}

#[allow(non_snake_case)]
pub fn verifyTzapX509PublicNoKey(archive_path: String, trusted_ca_certs: Vec<String>, trusted_system_roots: bool) -> String {
    let archive_path = match existing_archive_path_or_tzap_error(archive_path) {
        Ok(path) => path,
        Err(envelope) => return envelope,
    };
    zmanager_tzap_hosted::tzap_service::verify_tzap_x509_public_no_key(&archive_path, &trusted_ca_certs, trusted_system_roots)
}

#[allow(non_snake_case)]
pub fn inspectTzapX509Signer(archive_path: String, password: Option<String>) -> String {
    let archive_path = match existing_archive_path_or_tzap_error(archive_path) {
        Ok(path) => path,
        Err(envelope) => return envelope,
    };
    zmanager_tzap_hosted::tzap_service::inspect_tzap_x509_signer(&archive_path, password_ref(&password))
}

#[allow(non_snake_case)]
pub fn inspectTzapX509PublicNoKeySigner(archive_path: String) -> String {
    let archive_path = match existing_archive_path_or_tzap_error(archive_path) {
        Ok(path) => path,
        Err(envelope) => return envelope,
    };
    zmanager_tzap_hosted::tzap_service::inspect_tzap_x509_public_no_key_signer(&archive_path)
}

#[allow(non_snake_case)]
pub fn createTzapSelfSignedIdentity(identity_path: String, public_certificate_path: String, common_name: String, password: String) -> String {
    zmanager_tzap_hosted::tzap_service::create_tzap_self_signed_identity(&identity_path, Some(&public_certificate_path), &common_name, &password)
}

#[allow(non_snake_case)]
pub fn tzapAuthLogin(request: TzapAuthLoginRequest) -> Result<TzapAuthLoginResult, ZmanagerGuiError> {
    let response = tzap_call(
        serde_json::json!({
            "state_dir": request.state_dir,
            "account_key": request.account_key,
            "client_id": request.client_id,
            "redirect_uri": request.redirect_uri,
            "auth_base_url": request.auth_base_url,
            "account_base_url": request.account_base_url,
        }),
        |request_json| zmanager_tzap_hosted::tzap_service::tzap_auth_login_json(&request_json),
    )?;
    Ok(TzapAuthLoginResult { launch_url: tzap_response_string(&response, "launch_url")? })
}

#[allow(non_snake_case)]
pub fn tzapAuthCallback(request: TzapAuthCallbackRequest) -> Result<(), ZmanagerGuiError> {
    tzap_call(
        serde_json::json!({
            "state_dir": request.state_dir,
            "account_key": request.account_key,
            "client_id": request.client_id,
            "redirect_uri": request.redirect_uri,
            "auth_base_url": request.auth_base_url,
            "callback_url": request.callback_url,
            "state": request.state,
            "handoff_code": request.handoff_code,
        }),
        |request_json| zmanager_tzap_hosted::tzap_service::tzap_auth_callback_json(&request_json),
    )?;
    Ok(())
}

#[allow(non_snake_case)]
pub fn tzapAuthStatus(request: TzapAuthStatusRequest) -> Result<TzapAuthStatusResult, ZmanagerGuiError> {
    let response = tzap_call(
        serde_json::json!({
            "state_dir": request.state_dir,
            "account_key": request.account_key,
        }),
        |request_json| zmanager_tzap_hosted::tzap_service::tzap_auth_status_json(&request_json),
    )?;
    Ok(TzapAuthStatusResult { authenticated: response.get("authenticated").and_then(serde_json::Value::as_bool).unwrap_or(false) })
}

pub fn tzap_auth_login_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_auth_login_json(&request_json)
}

pub fn tzap_auth_callback_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_auth_callback_json(&request_json)
}

pub fn tzap_auth_status_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_auth_status_json(&request_json)
}

pub fn tzap_auth_forget_json(_request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_auth_forget_json(&_request_json)
}

pub fn tzap_auth_account_url_json(_request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_auth_account_url_json(&_request_json)
}

#[allow(non_snake_case)]
pub fn tzapCertificateInventory(request: TzapCertificateInventoryRequest) -> Result<TzapCertificateInventoryResult, ZmanagerGuiError> {
    let response = tzap_call(
        serde_json::json!({
            "state_dir": request.state_dir,
            "account_key": request.account_key,
        }),
        |request_json| zmanager_tzap_hosted::tzap_service::tzap_certificate_inventory_json(&request_json),
    )?;
    let certificate_ids = tzap_response_field(&response, "inventory")?
        .get("certificates")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|certificate| certificate.get("certificate_id").and_then(serde_json::Value::as_str).map(str::to_owned))
        .collect();
    Ok(TzapCertificateInventoryResult { certificate_ids })
}

#[allow(non_snake_case)]
pub fn tzapCertEnroll(request: TzapCertEnrollRequest) -> Result<(), ZmanagerGuiError> {
    tzap_call(
        serde_json::json!({
            "state_dir": request.state_dir,
            "account_key": request.account_key,
            "service_base_url": request.service_base_url,
            "custom_trust_root_cert_paths": request.custom_trust_root_cert_paths,
            "requested_validity_seconds": request.requested_validity_seconds,
        }),
        |request_json| zmanager_tzap_hosted::tzap_service::tzap_cert_enroll_json(&request_json),
    )?;
    Ok(())
}

pub fn tzap_certificate_inventory_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_certificate_inventory_json(&request_json)
}

pub fn tzap_cert_enroll_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_cert_enroll_json(&request_json)
}

pub fn tzap_cert_renew_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_cert_renew_json(&request_json)
}

pub fn tzap_cert_revoke_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_cert_revoke_json(&request_json)
}

pub fn tzap_device_retire_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_device_retire_json(&request_json)
}

#[allow(non_snake_case)]
pub fn tzapDocumentSign(request: TzapDocumentSignRequest) -> Result<TzapDocumentSignResult, ZmanagerGuiError> {
    let response = tzap_call(
        serde_json::json!({
            "state_dir": request.state_dir,
            "account_key": request.account_key,
            "certificate_id": request.certificate_id,
            "payload": {
                "tzap_payload_version": request.payload.tzap_payload_version,
                "title": request.payload.title,
                "body": request.payload.body,
            },
        }),
        |request_json| zmanager_tzap_hosted::tzap_service::tzap_document_sign_json(&request_json),
    )?;
    let envelope = tzap_response_field(&response, "envelope")?;
    let envelope_json = serde_json::to_string(&envelope).map_err(|error| map_tzap_error(format!("failed to serialize signed envelope: {error}")))?;
    Ok(TzapDocumentSignResult { envelope_json })
}

#[allow(non_snake_case)]
pub fn tzapDocumentVerify(request: TzapDocumentVerifyRequest) -> Result<TzapDocumentVerifyResult, ZmanagerGuiError> {
    let envelope: serde_json::Value =
        serde_json::from_str(&request.envelope_json).map_err(|error| map_tzap_error(format!("invalid signed envelope: {error}")))?;
    let response = tzap_call(
        serde_json::json!({
            "envelope": envelope,
            "custom_trust_root_cert_paths": request.custom_trust_root_cert_paths,
            "verifier_time_unix_seconds": request.verifier_time_unix_seconds,
        }),
        |request_json| zmanager_tzap_hosted::tzap_service::tzap_document_verify_json(&request_json),
    )?;
    Ok(TzapDocumentVerifyResult { state: tzap_response_string(&response, "state")? })
}

pub fn tzap_document_verify_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_document_verify_json(&request_json)
}

pub fn tzap_recipient_key_generate_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_recipient_key_generate_json(&request_json)
}

pub fn tzap_recipient_key_remove_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_recipient_key_remove_json(&request_json)
}

pub fn tzap_contact_export_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_contact_export_json(&request_json)
}

pub fn tzap_contact_import_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_contact_import_json(&request_json)
}

pub fn tzap_contact_list_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_contact_list_json(&request_json)
}

pub fn tzap_contact_remove_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_contact_remove_json(&request_json)
}

pub fn tzap_share_create_json(request_json: String) -> String {
    zmanager_tzap_hosted::tzap_service::tzap_share_create_json(&request_json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tzap_recovery_maps_missing_password_to_retryable_password_error() {
        let error = map_tzap_recovery_error(zmanager_core::engine::tzap::TzapError::PasswordRequired);
        assert!(matches!(
            error,
            ZmanagerGuiError::Bridge {
                code,
                recovery_hint: Some(_),
                retryable: true,
                ..
            } if code == ERROR_PASSWORD_REQUIRED
        ));
    }

    #[test]
    fn test_tzap_ffi_missing_paths() {
        let missing = "non_existent_archive_12345.tzap".to_string();
        let summary = tzapPublicMetadataSummary(missing.clone());
        assert!(summary.contains("\"ok\":false"));

        let display_summary = tzapPublicMetadataDisplaySummary(missing.clone());
        assert!(display_summary.contains("\"ok\":false"));

        let verify = verifyTzapX509(missing.clone(), None, vec![], false);
        assert!(verify.contains("\"ok\":false"));

        let verify_pub = verifyTzapX509PublicNoKey(missing.clone(), vec![], false);
        assert!(verify_pub.contains("\"ok\":false"));

        let inspect = inspectTzapX509Signer(missing.clone(), None);
        assert!(inspect.contains("\"ok\":false"));

        let inspect_pub = inspectTzapX509PublicNoKeySigner(missing);
        assert!(inspect_pub.contains("\"ok\":false"));
    }

    #[test]
    fn test_tzap_ffi_json_endpoints() {
        let temp_dir = std::env::temp_dir().join(format!(
            "zmanager-ffi-json-endpoints-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("test state directory should be created");
        let state_dir = temp_dir.to_string_lossy().into_owned();
        let empty_req = serde_json::json!({ "state_dir": state_dir }).to_string();
        assert!(!tzap_auth_login_json(empty_req.clone()).is_empty());
        assert!(!tzap_auth_callback_json(empty_req.clone()).is_empty());
        assert!(!tzap_auth_status_json(empty_req.clone()).is_empty());
        assert!(!tzap_certificate_inventory_json(empty_req.clone()).is_empty());
        assert!(!tzap_cert_enroll_json(empty_req.clone()).is_empty());
        assert!(!tzap_document_verify_json(empty_req.clone()).is_empty());
        assert!(!tzap_auth_forget_json(empty_req.clone()).is_empty());
        assert!(!tzap_auth_account_url_json(empty_req.clone()).is_empty());
        assert!(!tzap_cert_renew_json(empty_req.clone()).is_empty());
        assert!(!tzap_cert_revoke_json(empty_req.clone()).is_empty());
        assert!(!tzap_device_retire_json(empty_req.clone()).is_empty());
        assert!(!tzap_recipient_key_generate_json(empty_req.clone()).is_empty());
        assert!(!tzap_recipient_key_remove_json(empty_req.clone()).is_empty());
        assert!(!tzap_contact_export_json(empty_req.clone()).is_empty());
        assert!(!tzap_contact_import_json(empty_req.clone()).is_empty());
        assert!(!tzap_contact_list_json(empty_req.clone()).is_empty());
        assert!(!tzap_contact_remove_json(empty_req.clone()).is_empty());
        assert!(!tzap_share_create_json(empty_req).is_empty());
        std::fs::remove_dir_all(&temp_dir).expect("test state directory should be removable");
    }

    #[test]
    fn test_tzap_ffi_typed_endpoints() {
        let temp_dir = std::env::temp_dir().join(format!("zmanager-ffi-tzap-test-{}", std::process::id()));
        let state_dir = temp_dir.to_string_lossy().into_owned();

        let status = tzapAuthStatus(TzapAuthStatusRequest { state_dir: state_dir.clone(), account_key: "test".to_owned() });
        assert!(matches!(status, Ok(TzapAuthStatusResult { authenticated: false })));

        let inventory = tzapCertificateInventory(TzapCertificateInventoryRequest { state_dir: state_dir.clone(), account_key: "test".to_owned() });
        assert!(matches!(inventory, Ok(TzapCertificateInventoryResult { ref certificate_ids }) if certificate_ids.is_empty()));

        let enroll = tzapCertEnroll(TzapCertEnrollRequest {
            state_dir: state_dir.clone(),
            account_key: "test".to_owned(),
            service_base_url: String::new(),
            custom_trust_root_cert_paths: vec![],
            requested_validity_seconds: 0,
        });
        assert!(enroll.is_err());

        let sign = tzapDocumentSign(TzapDocumentSignRequest {
            state_dir: state_dir.clone(),
            account_key: "test".to_owned(),
            certificate_id: "missing".to_owned(),
            payload: TzapDocumentPayload { tzap_payload_version: 1, title: "t".to_owned(), body: "b".to_owned() },
        });
        assert!(sign.is_err());

        let verify = tzapDocumentVerify(TzapDocumentVerifyRequest {
            envelope_json: "{}".to_owned(),
            custom_trust_root_cert_paths: vec![],
            verifier_time_unix_seconds: 0,
        });
        assert!(verify.is_err());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
