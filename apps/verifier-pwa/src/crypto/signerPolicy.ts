/**
 * Canonical signer-role policy for all 24 BTL CloudEvents types.
 * Mirrors packages/btl_contracts/signer_policy.py (P3-D03 §3, ADR-02, ADR-04, TEST-09).
 */

import { BtlCryptoError, type SignatureEntry } from "./types";

export interface SignerPolicy {
  requiredCount: 1 | 2;
  requiredRoles?: readonly string[];
  allowedRoles?: readonly string[];
  isSensitiveDualKey?: boolean;
  isKeyLifecycleDualProof?: boolean;
}

const DUAL_PREP_APPROVER: SignerPolicy = {
  requiredCount: 2,
  requiredRoles: ["preparer", "approver"],
  isSensitiveDualKey: true,
};

const DUAL_REVIEW_APPROVER: SignerPolicy = {
  requiredCount: 2,
  requiredRoles: ["reviewer", "approver"],
  isSensitiveDualKey: true,
};

const SINGLE_SERVICE: SignerPolicy = {
  requiredCount: 1,
  allowedRoles: ["service"],
};

const SINGLE_SERVICE_OR_OFFICER: SignerPolicy = {
  requiredCount: 1,
  allowedRoles: ["service", "officer"],
};

export const EVENT_SIGNER_POLICY: Readonly<Record<string, SignerPolicy>> = {
  // Certificates (4 — dual-key sensitive)
  "gov.record.issued": DUAL_PREP_APPROVER,
  "gov.record.corrected": DUAL_PREP_APPROVER,
  "gov.record.revoked": DUAL_PREP_APPROVER,
  "gov.record.reinstated": DUAL_PREP_APPROVER,
  // Land Mutation (8 — 3 dual-key sensitive, 5 single-key)
  "gov.land.registration.recorded": SINGLE_SERVICE,
  "gov.land.mutation.initiated": SINGLE_SERVICE_OR_OFFICER,
  "gov.land.notice.issued": SINGLE_SERVICE_OR_OFFICER,
  "gov.land.notice.served": SINGLE_SERVICE_OR_OFFICER,
  "gov.land.objection.recorded": SINGLE_SERVICE_OR_OFFICER,
  "gov.land.mutation.certified": DUAL_PREP_APPROVER,
  "gov.land.ror.updated": DUAL_PREP_APPROVER,
  "gov.land.mutation.corrected": DUAL_PREP_APPROVER,
  // RTI Process (7 — 3 dual-key sensitive, 4 single-key)
  "gov.rti.application.received": SINGLE_SERVICE,
  "gov.rti.application.assigned": SINGLE_SERVICE_OR_OFFICER,
  "gov.rti.application.transferred": SINGLE_SERVICE_OR_OFFICER,
  "gov.rti.response.issued": DUAL_PREP_APPROVER,
  "gov.rti.response.supplemented": DUAL_PREP_APPROVER,
  "gov.rti.appeal.received": SINGLE_SERVICE,
  "gov.rti.appeal.decided": DUAL_PREP_APPROVER,
  // Issuer Key Lifecycle (3 — 2 dual-proof, 1 single-key emergency revocation)
  "gov.issuer.key.registered": {
    requiredCount: 2,
    requiredRoles: ["key_admin", "onboarding_auth"],
    isKeyLifecycleDualProof: true,
  },
  "gov.issuer.key.rotated": {
    requiredCount: 2,
    requiredRoles: ["old_admin", "new_key_pop"],
    isKeyLifecycleDualProof: true,
  },
  "gov.issuer.key.revoked": {
    requiredCount: 1,
    allowedRoles: ["key_admin", "security_auth"],
  },
  // Dispute Lifecycle (2 — 1 ephemeral holder, 1 dual-key sensitive)
  "gov.record.dispute.raised": {
    requiredCount: 1,
    allowedRoles: ["holder"],
  },
  "gov.record.dispute.resolved": DUAL_REVIEW_APPROVER,
};

export function validateSignerPolicy(
  eventType: string,
  signatures: readonly SignatureEntry[]
): SignerPolicy {
  const policy = Object.hasOwn(EVENT_SIGNER_POLICY, eventType)
    ? EVENT_SIGNER_POLICY[eventType]
    : undefined;
  if (!policy) {
    throw new BtlCryptoError(
      "UNKNOWN_EVENT_TYPE",
      `Event type '${eventType}' has no registered signer policy.`
    );
  }
  if (signatures.length !== policy.requiredCount) {
    throw new BtlCryptoError(
      "SIGNER_COUNT_MISMATCH",
      `Event requires exactly ${policy.requiredCount} signature(s); found ${signatures.length}.`
    );
  }
  const roles = signatures.map((s) => s.role);
  const keyIds = signatures.map((s) => s.key_id);
  if (new Set(keyIds).size !== policy.requiredCount) {
    throw new BtlCryptoError(
      "DUPLICATE_SIGNER_KEY",
      "Distinct signing keys are required for each signature slot."
    );
  }
  if (new Set(roles).size !== policy.requiredCount) {
    throw new BtlCryptoError(
      "DUPLICATE_SIGNER_ROLE",
      "Distinct signer roles are required for each signature slot."
    );
  }
  if (policy.requiredCount === 2) {
    const req = new Set(policy.requiredRoles ?? []);
    if (!roles.every((r) => req.has(r))) {
      throw new BtlCryptoError(
        "INVALID_SIGNER_ROLE",
        "Provided signature roles do not match required dual-key policy."
      );
    }
  } else {
    const allowed = new Set(policy.allowedRoles ?? []);
    if (!allowed.has(roles[0]!)) {
      throw new BtlCryptoError(
        "INVALID_SIGNER_ROLE",
        "Provided signature role is not permitted for this event type."
      );
    }
  }
  return policy;
}
