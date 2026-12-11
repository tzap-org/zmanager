//! Internal organization of the zmanager FFI bridge.
//!
//! The public FFI surface (types + functions declared in `zmanager_ffi.udl`)
//! is re-exported from this module so that the crate root stays a thin
//! facade. All helpers here are crate-internal (`pub(crate)`) and never
//! reach the exported surface.

mod error;
mod event;
mod ops;
mod session;
mod types;
mod util;

#[cfg(test)]
mod tests;

pub use ops::archive::{
    bridgeInfo, cancelJob, clearSensitiveState, closeArchiveSession, detectArchive, extractArchiveSessionEntry, healthcheck, listArchive, listArchiveSession,
    listFormats, materializePreview, openArchiveSession, planCreate, planExtract, pollJobEvents, startCreate, startExtract, testArchive,
};
pub use ops::localsend::{
    localsendCancelSend, localsendDiscover, localsendPollEvents, localsendRespondToTransfer, localsendSendFile, localsendSetIdentityDir,
    localsendStartReceiver, localsendStopReceiver,
};
pub use ops::tzap::{
    createTzapSelfSignedIdentity, inspectTzapX509PublicNoKeySigner, inspectTzapX509Signer, tzap_auth_account_url_json, tzap_auth_callback_json,
    tzap_auth_forget_json, tzap_auth_login_json, tzap_auth_status_json, tzap_cert_enroll_json, tzap_cert_renew_json, tzap_cert_revoke_json,
    tzap_certificate_inventory_json, tzap_contact_export_json, tzap_contact_import_json, tzap_contact_list_json, tzap_contact_remove_json,
    tzap_device_retire_json, tzap_document_verify_json, tzap_recipient_key_generate_json, tzap_recipient_key_remove_json, tzap_share_create_json,
    tzapAuthCallback, tzapAuthLogin, tzapAuthStatus, tzapCertEnroll, tzapCertificateInventory, tzapDocumentSign, tzapDocumentVerify,
    tzapPublicMetadataDisplaySummary, tzapPublicMetadataSummary, verifyTzapX509, verifyTzapX509PublicNoKey,
    tzapRecovery,
};
pub use types::{
    ArchiveEntry, ArchiveEntryKind, ArchiveFormat, ArchiveJobEvent, ArchiveJobEventKind, ArchiveJobKind, ArchiveJobStatus, ArchiveSessionCloseRequest,
    ArchiveSessionCloseResult, ArchiveSessionEntry, ArchiveSessionExtractRequest, ArchiveSessionExtractResult, ArchiveSessionListRequest,
    ArchiveSessionListResult, ArchiveSessionOpenRequest, ArchiveSessionOpenResult, BridgeError, BridgeInfo, BridgeSeverity, CancelJobRequest, CancelJobResult,
    CancelSendRequest, ClearSensitiveStateResult, CreateArchiveFormat, CreatePlanEntry, DetectArchiveRequest, DetectArchiveResult, DeviceInfoDto,
    DiscoverRequest, ExtractionCollisionPolicy, ExtractionPlanEntry, ExtractionPlanEntryStatus, FormatDescriptor, HealthcheckResult, JobTerminalSummary,
    ListArchiveRequest, ListArchiveResult, ListFormatsResult, MaterializePreviewRequest, MaterializePreviewResult, PlanCreateRequest, PlanCreateResult,
    PlanExtractRequest, PlanExtractResult, PollEventsResult, PollJobEventsRequest, PollJobEventsResult, QueuedEvent, RespondToTransferRequest, SendFileRequest,
    SendFileResult, StartCreateRequest, StartExtractRequest, StartJobResult, StartReceiverRequest, TestArchiveRequest, TestArchiveResult, TransferDecisionKind,
    TransferFile, TzapAuthCallbackRequest, TzapAuthLoginRequest, TzapAuthLoginResult, TzapAuthStatusRequest, TzapAuthStatusResult, TzapCertEnrollRequest,
    TzapCertificateInventoryRequest, TzapCertificateInventoryResult, TzapDocumentPayload, TzapDocumentSignRequest, TzapDocumentSignResult,
    TzapDocumentVerifyRequest, TzapDocumentVerifyResult, TzapRecoveryRequest, TzapRecoveryResult, ZmanagerGuiError,
};
