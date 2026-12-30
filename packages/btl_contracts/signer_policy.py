"""Canonical signer-role policy for all 24 BTL CloudEvents types.

Aligned with P3-D03 §3, ADR-02, ADR-04, ADR-09, and TEST-09:
- 11 sensitive operational/dispute types require 2 distinct roles & key_ids.
- 2 key lifecycle types require dual-proof authorization (2 distinct roles & key_ids).
- 11 remaining event types require exactly 1 authorized signature.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Literal, Protocol

from packages.btl_contracts.errors import SignerPolicyError


class HasRoleAndKeyId(Protocol):
    """Minimal protocol satisfied by SignatureEntry and runtime signature objects."""

    @property
    def role(self) -> str: ...

    @property
    def key_id(self) -> str: ...


@dataclass(frozen=True, slots=True)
class SignerPolicy:
    """Immutable authorization policy describing required signatures for an event type."""

    required_count: Literal[1, 2]
    required_roles: frozenset[str] = frozenset()
    allowed_roles: frozenset[str] = frozenset()
    is_sensitive_dual_key: bool = False
    is_key_lifecycle_dual_proof: bool = False

    def __post_init__(self) -> None:
        if self.required_count == 2:
            if len(self.required_roles) != 2:
                raise ValueError("Dual-key policy must specify exactly 2 required_roles.")
            if self.allowed_roles:
                raise ValueError("Dual-key policy must use required_roles, not allowed_roles.")
        elif self.required_count == 1:
            if not self.allowed_roles:
                raise ValueError("Single-key policy must specify non-empty allowed_roles.")
            if self.required_roles:
                raise ValueError("Single-key policy must use allowed_roles, not required_roles.")
            if self.is_sensitive_dual_key or self.is_key_lifecycle_dual_proof:
                raise ValueError("Single-key policy cannot be flagged as dual-key.")


_DUAL_PREP_APPROVER = SignerPolicy(
    required_count=2,
    required_roles=frozenset({"preparer", "approver"}),
    is_sensitive_dual_key=True,
)
_DUAL_REVIEW_APPROVER = SignerPolicy(
    required_count=2,
    required_roles=frozenset({"reviewer", "approver"}),
    is_sensitive_dual_key=True,
)
_SINGLE_SERVICE = SignerPolicy(
    required_count=1,
    allowed_roles=frozenset({"service"}),
)
_SINGLE_SERVICE_OR_OFFICER = SignerPolicy(
    required_count=1,
    allowed_roles=frozenset({"service", "officer"}),
)

EVENT_SIGNER_POLICY: Final[dict[str, SignerPolicy]] = {
    # Certificates (4 — all dual-key sensitive: preparer + approver)
    "gov.record.issued": _DUAL_PREP_APPROVER,
    "gov.record.corrected": _DUAL_PREP_APPROVER,
    "gov.record.revoked": _DUAL_PREP_APPROVER,
    "gov.record.reinstated": _DUAL_PREP_APPROVER,
    # Land Mutation (8 — 3 dual-key sensitive, 5 single-key)
    "gov.land.registration.recorded": _SINGLE_SERVICE,
    "gov.land.mutation.initiated": _SINGLE_SERVICE_OR_OFFICER,
    "gov.land.notice.issued": _SINGLE_SERVICE_OR_OFFICER,
    "gov.land.notice.served": _SINGLE_SERVICE_OR_OFFICER,
    "gov.land.objection.recorded": _SINGLE_SERVICE_OR_OFFICER,
    "gov.land.mutation.certified": _DUAL_PREP_APPROVER,
    "gov.land.ror.updated": _DUAL_PREP_APPROVER,
    "gov.land.mutation.corrected": _DUAL_PREP_APPROVER,
    # RTI Process (7 — 3 dual-key sensitive, 4 single-key)
    "gov.rti.application.received": _SINGLE_SERVICE,
    "gov.rti.application.assigned": _SINGLE_SERVICE_OR_OFFICER,
    "gov.rti.application.transferred": _SINGLE_SERVICE_OR_OFFICER,
    "gov.rti.response.issued": _DUAL_PREP_APPROVER,
    "gov.rti.response.supplemented": _DUAL_PREP_APPROVER,
    "gov.rti.appeal.received": _SINGLE_SERVICE,
    "gov.rti.appeal.decided": _DUAL_PREP_APPROVER,
    # Issuer Key Lifecycle (3 — 2 dual-proof, 1 single-key emergency revocation)
    "gov.issuer.key.registered": SignerPolicy(
        required_count=2,
        required_roles=frozenset({"key_admin", "onboarding_auth"}),
        is_key_lifecycle_dual_proof=True,
    ),
    "gov.issuer.key.rotated": SignerPolicy(
        required_count=2,
        required_roles=frozenset({"old_admin", "new_key_pop"}),
        is_key_lifecycle_dual_proof=True,
    ),
    "gov.issuer.key.revoked": SignerPolicy(
        required_count=1,
        allowed_roles=frozenset({"key_admin", "security_auth"}),
    ),
    # Dispute Lifecycle (2 — 1 ephemeral holder, 1 dual-key sensitive)
    "gov.record.dispute.raised": SignerPolicy(
        required_count=1,
        allowed_roles=frozenset({"holder"}),
    ),
    "gov.record.dispute.resolved": _DUAL_REVIEW_APPROVER,
}

SENSITIVE_DUAL_KEY_TYPES: Final[frozenset[str]] = frozenset(
    event_type for event_type, policy in EVENT_SIGNER_POLICY.items() if policy.is_sensitive_dual_key
)
KEY_LIFECYCLE_DUAL_PROOF_TYPES: Final[frozenset[str]] = frozenset(
    event_type
    for event_type, policy in EVENT_SIGNER_POLICY.items()
    if policy.is_key_lifecycle_dual_proof
)


def validate_signer_policy(
    event_type: str,
    signatures: Sequence[HasRoleAndKeyId],
) -> SignerPolicy:
    """Enforce role and distinct key_id cardinality against EVENT_SIGNER_POLICY.

    Raises SignerPolicyError (HTTP 422) on any violation, including reusing the
    same key_id under two different roles (TEST-09).
    """
    policy = EVENT_SIGNER_POLICY.get(event_type)
    if policy is None:
        raise SignerPolicyError(
            code="UNKNOWN_EVENT_TYPE",
            message="Event type has no registered signer policy.",
        )

    if len(signatures) != policy.required_count:
        raise SignerPolicyError(
            code="SIGNER_COUNT_MISMATCH",
            message=f"Event requires exactly {policy.required_count} signature(s).",
        )

    roles = [sig.role for sig in signatures]
    key_ids = [sig.key_id for sig in signatures]

    if len(set(key_ids)) != policy.required_count:
        raise SignerPolicyError(
            code="DUPLICATE_SIGNER_KEY",
            message="Distinct signing keys are required for each signature slot.",
        )

    if len(set(roles)) != policy.required_count:
        raise SignerPolicyError(
            code="DUPLICATE_SIGNER_ROLE",
            message="Distinct signer roles are required for each signature slot.",
        )

    if policy.required_count == 2:
        if frozenset(roles) != policy.required_roles:
            raise SignerPolicyError(
                code="INVALID_SIGNER_ROLE",
                message="Provided signature roles do not match required dual-key policy.",
            )
    elif roles[0] not in policy.allowed_roles:
        raise SignerPolicyError(
            code="INVALID_SIGNER_ROLE",
            message="Provided signature role is not permitted for this event type.",
        )

    return policy
