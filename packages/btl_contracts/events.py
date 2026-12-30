"""Strict CloudEvents 1.0 + 24 canonical event data models (P3-D03 §3, ADR-10).

All models enforce:
- ``ConfigDict(extra="forbid", strict=True, frozen=True)``
- Zero free-text fields (enums, hashes, opaque refs, UTC timestamps, ints only)
- Strict lowercase hex regex on SHA-256 commitments and HMAC-SHA256 uniqueness tags
- Strict canonical base64 decoding to exact Ed25519 key (32B) and signature (64B) lengths
- Recursive prohibited PII / secret field blocklist check anywhere in an envelope
- Signer-policy validation via ``EVENT_SIGNER_POLICY`` (distinct roles & key_ids)
"""

from __future__ import annotations

import base64
import binascii
import re
from datetime import UTC, date, datetime
from typing import Annotated, Any, Final, Literal, Union

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    model_validator,
)

from packages.btl_common.constants import (
    ED25519_PUBLIC_KEY_LEN,
    ED25519_SIGNATURE_LEN,
)
from packages.btl_contracts.errors import (
    ContractError,
    ProhibitedFieldError,
    SchemaValidationError,
)
from packages.btl_contracts.safe_json import parse_safe_json_object
from packages.btl_contracts.signer_policy import EVENT_SIGNER_POLICY, validate_signer_policy

# --- Regex Patterns ---
_SHA256_COMMITMENT_RE: Final[str] = r"^sha256:[0-9a-f]{64}$"
_HMAC_TAG_RE: Final[str] = r"^hmac-sha256:[0-9a-f]{64}$"
_SAFE_ID_RE: Final[str] = r"^[A-Za-z0-9._:-]{1,128}$"
_KEY_ID_RE: Final[str] = r"^[A-Za-z0-9._:-]{4,64}$"
_SOURCE_RE: Final[str] = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$"
_CODE_RE: Final[str] = r"^[A-Z0-9_]{2,32}$"
_ISO_DATE_RE: Final[str] = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
_RFC3339_UTC_RE: Final[re.Pattern[str]] = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)$"
)
_BASE64_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

# Prohibited PII / free-text / secret key names blocked anywhere in an envelope (NF01/NF05/T07)
PROHIBITED_FIELD_NAMES: Final[frozenset[str]] = frozenset(
    {
        "name",
        "full_name",
        "first_name",
        "last_name",
        "applicant_name",
        "citizen_name",
        "holder_name",
        "aadhaar",
        "aadhar",
        "uid",
        "uidai",
        "pan",
        "pan_number",
        "mobile",
        "phone",
        "telephone",
        "email",
        "e_mail",
        "address",
        "street",
        "pincode",
        "dob",
        "date_of_birth",
        "birth_date",
        "reply_text",
        "response_text",
        "notes",
        "note",
        "comment",
        "comments",
        "free_text",
        "description",
        "remarks",
        "remark",
        "body",
        "message",
        "text",
        "nonce",
        "nonce_b64",
        "secret",
        "hmac_secret",
        "private_key",
        "password",
        "token",
        "parcel_raw",
    }
)


# --- Custom Validators ---
def _validate_rfc3339_utc(value: str) -> str:
    if not _RFC3339_UTC_RE.fullmatch(value):
        raise ValueError("Timestamp must be RFC 3339 UTC ending in 'Z' or '+00:00'.")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo != UTC:
        raise ValueError("Timestamp must use UTC offset.")
    return value


def _reject_bool_for_int(value: Any) -> Any:
    """Reject Python bool values (True/False) before Literal[1] equality checks."""
    if isinstance(value, bool):
        raise ValueError("Boolean value is not permitted for integer version field.")
    return value


def _validate_iso_date(value: str) -> str:
    if not re.fullmatch(_ISO_DATE_RE, value):
        raise ValueError("Date must use YYYY-MM-DD format.")
    date.fromisoformat(value)
    return value


def _validate_canonical_b64_exact(value: str, expected_len: int) -> str:
    if not _BASE64_RE.fullmatch(value):
        raise ValueError("Value must be canonical base64.")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Value is not valid base64.") from exc
    if base64.b64encode(decoded).decode("ascii") != value:
        raise ValueError("Value must use canonical base64 encoding.")
    if len(decoded) != expected_len:
        raise ValueError(f"Decoded byte length must equal {expected_len}.")
    return value


def _validate_ed25519_pubkey_b64(value: str) -> str:
    return _validate_canonical_b64_exact(value, ED25519_PUBLIC_KEY_LEN)


def _validate_ed25519_sig_b64(value: str) -> str:
    return _validate_canonical_b64_exact(value, ED25519_SIGNATURE_LEN)


def _reject_prohibited_fields_iteratively(obj: Any) -> None:
    """Walk parsed JSON object iteratively and block prohibited PII/secret keys."""
    stack: list[Any] = [obj]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                if isinstance(key, str) and key.strip().casefold() in PROHIBITED_FIELD_NAMES:
                    raise ProhibitedFieldError()
                stack.append(value)
        elif isinstance(current, list):
            stack.extend(current)


# --- Constrained Scalar Types ---
SafeId = Annotated[str, Field(pattern=_SAFE_ID_RE, min_length=1, max_length=128)]
KeyId = Annotated[str, Field(pattern=_KEY_ID_RE, min_length=4, max_length=64)]
SourceUri = Annotated[str, Field(pattern=_SOURCE_RE, min_length=1, max_length=128)]
CodeToken = Annotated[str, Field(pattern=_CODE_RE, min_length=2, max_length=32)]
Sha256Commitment = Annotated[str, Field(pattern=_SHA256_COMMITMENT_RE)]
HmacSha256Tag = Annotated[str, Field(pattern=_HMAC_TAG_RE)]
IsoDate = Annotated[
    str,
    Field(pattern=_ISO_DATE_RE, min_length=10, max_length=10),
    AfterValidator(_validate_iso_date),
]
Rfc3339Utc = Annotated[
    str,
    Field(
        pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)$",
        min_length=20,
        max_length=32,
    ),
    AfterValidator(_validate_rfc3339_utc),
]
Ed25519PubKeyB64 = Annotated[
    str,
    Field(min_length=44, max_length=44, pattern=r"^[A-Za-z0-9+/]{43}=$"),
    AfterValidator(_validate_ed25519_pubkey_b64),
]
Ed25519SigB64 = Annotated[
    str,
    Field(min_length=88, max_length=88, pattern=r"^[A-Za-z0-9+/]{86}==$"),
    AfterValidator(_validate_ed25519_sig_b64),
]
StrictLiteralOne = Annotated[
    Literal[1],
    BeforeValidator(_reject_bool_for_int),
]

# --- Canonical Enums ---
CanonicalEventType = Literal[
    # Certificates (4)
    "gov.record.issued",
    "gov.record.corrected",
    "gov.record.revoked",
    "gov.record.reinstated",
    # Land Mutation (8)
    "gov.land.registration.recorded",
    "gov.land.mutation.initiated",
    "gov.land.notice.issued",
    "gov.land.notice.served",
    "gov.land.objection.recorded",
    "gov.land.mutation.certified",
    "gov.land.ror.updated",
    "gov.land.mutation.corrected",
    # RTI Process (7)
    "gov.rti.application.received",
    "gov.rti.application.assigned",
    "gov.rti.application.transferred",
    "gov.rti.response.issued",
    "gov.rti.response.supplemented",
    "gov.rti.appeal.received",
    "gov.rti.appeal.decided",
    # Issuer Key Lifecycle (3)
    "gov.issuer.key.registered",
    "gov.issuer.key.rotated",
    "gov.issuer.key.revoked",
    # Dispute Lifecycle (2)
    "gov.record.dispute.raised",
    "gov.record.dispute.resolved",
]

SubmissionClass = Literal["NORMAL", "LATE_SUBMISSION", "BACKFILL"]
RecordType = Literal["income_certificate", "domicile_certificate", "caste_certificate"]
CorrectionReasonCode = Literal[
    "CLERICAL_ERROR",
    "INCOME_REASSESSMENT",
    "ADDRESS_UPDATE",
    "CATEGORY_UPDATE",
    "COURT_DIRECTION",
    "AUDIT_FINDING",
]
RevocationReasonCode = Literal[
    "FRAUD_FOUND",
    "ELIGIBILITY_FAILED",
    "ISSUED_IN_ERROR",
    "DUPLICATE_RECORD",
    "COURT_ORDER",
    "KEY_COMPROMISE",
]
ReinstatementReasonCode = Literal[
    "APPEAL_ALLOWED",
    "COURT_ORDER",
    "ERROR_REVERSED",
    "REVIEW_UPHELD",
]
ObjectionClass = Literal[
    "TITLE_DISPUTE",
    "BOUNDARY_DISPUTE",
    "SUCCESSION_CLAIM",
    "ENCUMBRANCE_CLAIM",
    "DOCUMENT_DEFECT",
    "OTHER_PROCEDURAL",
]
AppealBasisCode = Literal["RESPONSE", "OVERDUE_30D"]
RtiAppealOutcomeCode = Literal[
    "ALLOWED",
    "PARTIALLY_ALLOWED",
    "DISMISSED",
    "REMANDED",
    "WITHDRAWN",
]
CutoverMode = Literal["IMMEDIATE", "GRACE_PERIOD"]
KeyRevocationReasonCode = Literal[
    "KEY_COMPROMISE",
    "KEY_LOST",
    "ROUTINE_DECOMMISSION",
    "ROLE_CHANGE",
    "POLICY_REVOCATION",
]
DisputeReasonCode = Literal[
    "FACTUAL_ERROR",
    "UNAUTHORIZED_ISSUE",
    "ALTERED_CONTENT",
    "MISSING_RECORD",
    "DUPLICATE_ISSUE",
    "PROCEDURAL_LAPSE",
]
DisputeOutcomeCode = Literal[
    "UPHELD_CORRECTED",
    "UPHELD_REVOKED",
    "REJECTED_VALID",
    "WITHDRAWN",
    "REFERRED",
]
RegisteredKeyRole = Literal[
    "preparer",
    "approver",
    "service",
    "officer",
    "key_admin",
    "security_auth",
    "onboarding_auth",
    "reviewer",
]
SignerRole = Literal[
    "preparer",
    "approver",
    "service",
    "officer",
    "key_admin",
    "security_auth",
    "onboarding_auth",
    "old_admin",
    "new_key_pop",
    "reviewer",
    "holder",
]


# --- Base Model ---
class StrictContractModel(BaseModel):
    """Base strict immutable Pydantic v2 model forbidding unknown fields."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class SignatureEntry(StrictContractModel):
    """Single detached Ed25519 signature over canonical CloudEvents envelope."""

    role: SignerRole
    key_id: KeyId
    alg: Literal["Ed25519"]
    value: Ed25519SigB64


class BaseEventData(StrictContractModel):
    """Common required metadata across all 24 canonical domain events."""

    schema_version: Literal["1.0"]
    issuer_id: SafeId
    decision_time: Rfc3339Utc
    submission_time: Rfc3339Utc
    submission_class: SubmissionClass
    coverage_start_date: IsoDate


# --- Certificates (4) ---
class RecordIssuedData(BaseEventData):
    record_type: RecordType
    record_commitment: Sha256Commitment
    uniqueness_tag: HmacSha256Tag | None = None
    # Optional SHA-256 commitment to raw 32-byte ephemeral holder Ed25519 pubkey (ADR-02)
    # Format: "sha256:" + sha256(raw_32b_ed25519_pubkey).hexdigest()
    holder_pubkey_sha256: Sha256Commitment | None = None
    record_version: StrictLiteralOne
    previous_event_id: None = None


class RecordCorrectedData(BaseEventData):
    record_type: RecordType
    record_commitment: Sha256Commitment
    record_version: Annotated[int, Field(ge=2)]
    previous_event_id: SafeId
    correction_reason_code: CorrectionReasonCode


class RecordRevokedData(BaseEventData):
    record_type: RecordType
    previous_event_id: SafeId
    revocation_reason_code: RevocationReasonCode
    effective_date: IsoDate


class RecordReinstatedData(BaseEventData):
    record_type: RecordType
    previous_event_id: SafeId
    reinstatement_reason_code: ReinstatementReasonCode
    order_ref_hash: Sha256Commitment


# --- Land Mutation (8) ---
class LandRegistrationRecordedData(BaseEventData):
    registration_ref: SafeId
    deed_commitment: Sha256Commitment
    sro_code: CodeToken


class LandMutationInitiatedData(BaseEventData):
    case_ref: SafeId
    registration_event_id: SafeId
    tehsil_code: CodeToken


class LandNoticeIssuedData(BaseEventData):
    case_ref: SafeId
    previous_event_id: SafeId
    notice_commitment: Sha256Commitment


class LandNoticeServedData(BaseEventData):
    case_ref: SafeId
    previous_event_id: SafeId
    service_proof_commitment: Sha256Commitment


class LandObjectionRecordedData(BaseEventData):
    case_ref: SafeId
    previous_event_id: SafeId
    objection_class: ObjectionClass


class LandMutationCertifiedData(BaseEventData):
    case_ref: SafeId
    previous_event_id: SafeId
    order_commitment: Sha256Commitment


class LandRorUpdatedData(BaseEventData):
    case_ref: SafeId
    previous_event_id: SafeId
    ror_commitment: Sha256Commitment
    uniqueness_tag: HmacSha256Tag
    record_version: Annotated[int, Field(ge=1)]


class LandMutationCorrectedData(BaseEventData):
    case_ref: SafeId
    previous_event_id: SafeId
    order_commitment: Sha256Commitment
    record_version: Annotated[int, Field(ge=2)]


# --- RTI Process (7) ---
class RtiApplicationReceivedData(BaseEventData):
    case_ref: SafeId
    case_commitment: Sha256Commitment
    office_code: CodeToken


class RtiApplicationAssignedData(BaseEventData):
    case_ref: SafeId
    previous_event_id: SafeId
    cpio_office_code: CodeToken


class RtiApplicationTransferredData(BaseEventData):
    case_ref: SafeId
    previous_event_id: SafeId
    target_authority_code: CodeToken
    transfer_ref: SafeId


class RtiResponseIssuedData(BaseEventData):
    case_ref: SafeId
    previous_event_id: SafeId
    response_commitment: Sha256Commitment
    response_version: StrictLiteralOne


class RtiResponseSupplementedData(BaseEventData):
    case_ref: SafeId
    previous_event_id: SafeId
    response_commitment: Sha256Commitment
    response_version: Annotated[int, Field(ge=2)]


class RtiAppealReceivedData(BaseEventData):
    case_ref: SafeId
    previous_event_id: SafeId
    appeal_ref: SafeId
    appeal_basis_code: AppealBasisCode


class RtiAppealDecidedData(BaseEventData):
    case_ref: SafeId
    previous_event_id: SafeId
    decision_commitment: Sha256Commitment
    outcome_code: RtiAppealOutcomeCode


# --- Issuer Key Lifecycle (3) ---
class IssuerKeyRegisteredData(BaseEventData):
    target_org_id: SafeId
    key_id: KeyId
    public_key_b64: Ed25519PubKeyB64
    role_enum: RegisteredKeyRole
    allowed_event_types: Annotated[list[CanonicalEventType], Field(min_length=1, max_length=24)]

    @model_validator(mode="after")
    def _ensure_unique_event_types(self) -> IssuerKeyRegisteredData:
        if len(set(self.allowed_event_types)) != len(self.allowed_event_types):
            raise ValueError("allowed_event_types must not contain duplicates.")
        return self


class IssuerKeyRotatedData(BaseEventData):
    target_org_id: SafeId
    old_key_id: KeyId
    new_key_id: KeyId
    new_public_key_b64: Ed25519PubKeyB64
    cutover_mode: CutoverMode

    @model_validator(mode="after")
    def _ensure_distinct_keys(self) -> IssuerKeyRotatedData:
        if self.old_key_id == self.new_key_id:
            raise ValueError("new_key_id must differ from old_key_id.")
        return self


class IssuerKeyRevokedData(BaseEventData):
    target_org_id: SafeId
    target_key_id: KeyId
    reason_code: KeyRevocationReasonCode
    compromise_start_index: Annotated[int, Field(ge=0)] | None = None


# --- Dispute Lifecycle (2) ---
class RecordDisputeRaisedData(BaseEventData):
    target_event_id: SafeId
    dispute_id: SafeId
    dispute_commitment: Sha256Commitment
    reason_code: DisputeReasonCode
    holder_pubkey_b64: Ed25519PubKeyB64


class RecordDisputeResolvedData(BaseEventData):
    dispute_id: SafeId
    previous_event_id: SafeId
    outcome_code: DisputeOutcomeCode
    linked_corrective_event_id: SafeId | None = None


EventDataUnion = Union[  # noqa: UP007 — explicit Union for Pydantic v2 strict schema export
    RecordIssuedData,
    RecordCorrectedData,
    RecordRevokedData,
    RecordReinstatedData,
    LandRegistrationRecordedData,
    LandMutationInitiatedData,
    LandNoticeIssuedData,
    LandNoticeServedData,
    LandObjectionRecordedData,
    LandMutationCertifiedData,
    LandRorUpdatedData,
    LandMutationCorrectedData,
    RtiApplicationReceivedData,
    RtiApplicationAssignedData,
    RtiApplicationTransferredData,
    RtiResponseIssuedData,
    RtiResponseSupplementedData,
    RtiAppealReceivedData,
    RtiAppealDecidedData,
    IssuerKeyRegisteredData,
    IssuerKeyRotatedData,
    IssuerKeyRevokedData,
    RecordDisputeRaisedData,
    RecordDisputeResolvedData,
]

EVENT_DATA_MODELS: Final[dict[str, type[BaseEventData]]] = {
    "gov.record.issued": RecordIssuedData,
    "gov.record.corrected": RecordCorrectedData,
    "gov.record.revoked": RecordRevokedData,
    "gov.record.reinstated": RecordReinstatedData,
    "gov.land.registration.recorded": LandRegistrationRecordedData,
    "gov.land.mutation.initiated": LandMutationInitiatedData,
    "gov.land.notice.issued": LandNoticeIssuedData,
    "gov.land.notice.served": LandNoticeServedData,
    "gov.land.objection.recorded": LandObjectionRecordedData,
    "gov.land.mutation.certified": LandMutationCertifiedData,
    "gov.land.ror.updated": LandRorUpdatedData,
    "gov.land.mutation.corrected": LandMutationCorrectedData,
    "gov.rti.application.received": RtiApplicationReceivedData,
    "gov.rti.application.assigned": RtiApplicationAssignedData,
    "gov.rti.application.transferred": RtiApplicationTransferredData,
    "gov.rti.response.issued": RtiResponseIssuedData,
    "gov.rti.response.supplemented": RtiResponseSupplementedData,
    "gov.rti.appeal.received": RtiAppealReceivedData,
    "gov.rti.appeal.decided": RtiAppealDecidedData,
    "gov.issuer.key.registered": IssuerKeyRegisteredData,
    "gov.issuer.key.rotated": IssuerKeyRotatedData,
    "gov.issuer.key.revoked": IssuerKeyRevokedData,
    "gov.record.dispute.raised": RecordDisputeRaisedData,
    "gov.record.dispute.resolved": RecordDisputeResolvedData,
}

# Compile-time module invariant: exact 24 canonical types aligned with EVENT_SIGNER_POLICY.
if len(EVENT_DATA_MODELS) != 24 or set(EVENT_DATA_MODELS.keys()) != set(EVENT_SIGNER_POLICY.keys()):
    raise RuntimeError("EVENT_DATA_MODELS and EVENT_SIGNER_POLICY must match all 24 types.")


class CloudEventEnvelope(StrictContractModel):
    """Canonical BTL CloudEvents 1.0 envelope with strict type-to-data binding."""

    specversion: Literal["1.0"]
    id: SafeId
    source: SourceUri
    type: CanonicalEventType
    subject: SafeId
    time: Rfc3339Utc
    datacontenttype: Literal["application/json"]
    data: EventDataUnion
    signatures: Annotated[list[SignatureEntry], Field(min_length=1, max_length=2)]

    @model_validator(mode="after")
    def _enforce_type_and_signer_policy(self) -> CloudEventEnvelope:
        expected_model = EVENT_DATA_MODELS[self.type]
        if type(self.data) is not expected_model:
            raise ValueError("Envelope data payload does not match declared CloudEvents type.")
        validate_signer_policy(self.type, self.signatures)
        return self


def parse_cloud_event_dict(payload: dict[str, Any]) -> CloudEventEnvelope:
    """Validate an already-safely-parsed JSON dict as a strict CloudEventEnvelope.

    Checks prohibited PII/secret keys first, then validates ``data`` directly
    against ``EVENT_DATA_MODELS[type]`` before assembling the envelope.
    """
    _reject_prohibited_fields_iteratively(payload)

    event_type = payload.get("type")
    if not isinstance(event_type, str) or event_type not in EVENT_DATA_MODELS:
        raise SchemaValidationError("Unsupported or missing CloudEvents type.")

    raw_data = payload.get("data")
    if not isinstance(raw_data, dict):
        raise SchemaValidationError("Envelope data field must be a JSON object.")

    data_model = EVENT_DATA_MODELS[event_type]
    try:
        validated_data = data_model.model_validate(raw_data)
    except ValidationError as exc:
        raise SchemaValidationError("Event data failed strict schema validation.") from exc

    # Reassemble envelope without mutating caller input.
    envelope_input = {**payload, "data": validated_data}
    try:
        envelope = CloudEventEnvelope.model_validate(envelope_input)
    except ContractError:
        raise
    except ValidationError as exc:
        # Preserve SignerPolicyError if raised inside model_validator
        for err in exc.errors():
            ctx_err = err.get("ctx", {}).get("error")
            if isinstance(ctx_err, ContractError):
                raise ctx_err from exc
        raise SchemaValidationError("CloudEvent envelope failed strict schema validation.") from exc
    return envelope


def parse_cloud_event_bytes(raw: bytes | bytearray | memoryview) -> CloudEventEnvelope:
    """Full ingestion parse pipeline: hostile-input safe JSON -> strict contract validation."""
    parsed = parse_safe_json_object(raw)
    return parse_cloud_event_dict(parsed)
