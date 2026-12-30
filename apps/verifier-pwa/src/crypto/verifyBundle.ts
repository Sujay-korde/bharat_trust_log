/**
 * Complete fail-closed offline DM-12 Proof Bundle verifier (DIAG-05, C1, TEST-05, TEST-10).
 *
 * ZERO NETWORK CALLS — NEVER imports or invokes fetch().
 * Verifies:
 *   1. Strict JSON parsing (rejects dup keys, floats, lone surrogates, prototype keys) & bundle completeness
 *   2. BTL:v1 nonce format (32B), commitment format/match (when recordDoc provided), holder_pubkey_sha256 binding
 *   3. W3C VC 2.0 DataIntegrityProof (eddsa-jcs-2022) with operator pinned key + @context injection defense
 *   4. CloudEvent RFC 8785 Ed25519 signatures (signer policy, org scoping, revocation by leaf_index / Suspect window)
 *   5. RFC 9162 inclusion proof for JCS(event) at leaf_index against checkpoint root
 *   6. Pinned origin check + >= 2 distinct valid pinned witness C2SP v1.1.0 cosignatures
 *   7. Checkpoint age & staleness check against configurable STALE_CHECKPOINT_HOURS (ADR-06, 24h default)
 */

import * as ed from "@noble/ed25519";
import { verifyWitnessQuorum } from "./c2sp";
import {
  computeHolderPubkeySha256,
  NONCE_BYTE_LEN,
  SHA256_PREFIXED_RE,
  verifyCommitment,
} from "./commitment";
import { base64ToBytesStrict, isBytes } from "./encoding";
import { HASH_LEN, verifyInclusionProof } from "./merkle";
import { canonicalize } from "./rfc8785";
import { isPlainObject, safeParseJson } from "./safeJson";
import { validateSignerPolicy } from "./signerPolicy";
import {
  BtlCryptoError,
  type CheckpointInfo,
  type CloudEventEnvelope,
  type KeyRegistrySnapshotEntry,
  type PinnedIssuerKey,
  type PinnedKeyStore,
  type SignatureEntry,
  type VerificationCheck,
  type VerificationResult,
  type VerifyBundleOptions,
} from "./types";
import { verifyDataIntegrityProof } from "./vcEddsaJcs";

export const DEFAULT_STALE_CHECKPOINT_HOURS = 24;
export const FAIL_CLOSED_HEADLINE = "Not Verified — No Proof, Not Genuine";
export const MATCH_BOUNDED_HEADLINE = "Cryptographic Match — Included as of Saved Checkpoint";
export const MATCH_STALE_HEADLINE =
  "Cryptographic Match (Stale Checkpoint) — Included as of Older Snapshot";

const COMMITMENT_FIELD_NAMES = [
  "record_commitment",
  "deed_commitment",
  "notice_commitment",
  "service_proof_commitment",
  "order_commitment",
  "ror_commitment",
  "case_commitment",
  "response_commitment",
  "decision_commitment",
  "dispute_commitment",
] as const;

const ALLOWED_BUNDLE_KEYS = new Set([
  "@context",
  "id",
  "type",
  "issuer",
  "bundle_version",
  "coverage_start_date",
  "submission_class",
  "nonce_b64",
  "event",
  "leaf_index",
  "inclusion_proof_b64",
  "checkpoint",
  "holder_pubkey_b64",
  "proof_kind",
  "record_doc",
  "proof",
]);

const ALLOWED_CHECKPOINT_KEYS = new Set([
  "origin",
  "tree_size",
  "root_hash_b64",
  "timestamp",
  "extension_lines",
  "witness_cosignatures",
  "verified_witness_count",
]);

const ALLOWED_EVENT_KEYS = new Set([
  "specversion",
  "id",
  "type",
  "source",
  "subject",
  "time",
  "datacontenttype",
  "data",
  "signatures",
]);

export function formatMandatoryOfflineWording(checkpointDateUtc: string): string {
  return `This record matches an entry in the log as of the saved checkpoint, dated ${checkpointDateUtc}. Offline, it cannot show later corrections or revocations, or that others saw the same log.`;
}

function failClosed(
  checks: VerificationCheck[],
  reasonCode: string,
  reasonMessage: string
): VerificationResult {
  return {
    verified: false,
    verdict: "NOT_VERIFIED",
    headline: FAIL_CLOSED_HEADLINE,
    reasonCode,
    reasonMessage,
    checks,
    summary: null,
    mandatoryOfflineWording: null,
  };
}

function extractCommitment(data: Record<string, unknown>): string | null {
  for (const field of COMMITMENT_FIELD_NAMES) {
    const val = data[field];
    if (typeof val === "string") {
      return val;
    }
  }
  return null;
}

function hasOnlyAllowedKeys(obj: Record<string, unknown>, allowed: Set<string>): string | null {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      return key;
    }
  }
  return null;
}

function resolveIssuerKey(
  pinnedKeys: PinnedKeyStore,
  issuerId: string,
  keyId: string,
  snapshot?: KeyRegistrySnapshotEntry[]
): PinnedIssuerKey | null {
  if (snapshot) {
    const snapMatch = snapshot.find((k) => k.key_id === keyId && k.org_id === issuerId);
    if (snapMatch) {
      return {
        key_id: snapMatch.key_id,
        role: snapMatch.role,
        alg: "Ed25519",
        public_key_b64: snapMatch.public_key_b64,
        status: snapMatch.status,
        compromise_start_index: snapMatch.compromise_start_index ?? null,
      };
    }
  }
  const issuer = Object.hasOwn(pinnedKeys.issuers, issuerId)
    ? pinnedKeys.issuers[issuerId]
    : undefined;
  if (!issuer) return null;
  return issuer.keys.find((k) => k.key_id === keyId) ?? null;
}

export async function verifyProofBundle(
  rawBundleInput: string | Uint8Array | unknown,
  options: VerifyBundleOptions
): Promise<VerificationResult> {
  const checks: VerificationCheck[] = [];
  const { pinnedKeys } = options;
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const staleThresholdHours = options.staleThresholdHours ?? DEFAULT_STALE_CHECKPOINT_HOURS;
  const simulateStale = options.simulateStale ?? false;

  // 1. Parse & validate bundle completeness (strict JSON, no dup keys, no floats, no __proto__)
  let parsed: unknown;
  try {
    if (typeof rawBundleInput === "string" || isBytes(rawBundleInput)) {
      // Allow up to 64 KB for full DM-12 bundle wrapping event + audit path + optional record_doc
      parsed = safeParseJson(rawBundleInput, {
        maxBytes: 65536,
        maxDepth: 6,
        maxStringLen: 256,
        allowFloats: false,
      });
    } else {
      parsed = rawBundleInput;
    }
  } catch (err) {
    const code = err instanceof BtlCryptoError ? err.code : "MALFORMED_BUNDLE";
    const msg = err instanceof BtlCryptoError ? err.message : "Failed to parse proof bundle JSON.";
    checks.push({ id: "structure", label: "Bundle structure & safe JSON", status: "fail", detail: msg });
    return failClosed(checks, code, msg);
  }

  if (!isPlainObject(parsed)) {
    checks.push({
      id: "structure",
      label: "Bundle structure & safe JSON",
      status: "fail",
      detail: "Proof bundle must be a JSON object.",
    });
    return failClosed(checks, "INVALID_BUNDLE", "Proof bundle must be a JSON object.");
  }

  const unknownBundleKey = hasOnlyAllowedKeys(parsed, ALLOWED_BUNDLE_KEYS);
  if (unknownBundleKey !== null) {
    const msg = `Unexpected unknown field '${unknownBundleKey}' in proof bundle.`;
    checks.push({ id: "structure", label: "Bundle structure & safe JSON", status: "fail", detail: msg });
    return failClosed(checks, "UNKNOWN_BUNDLE_FIELD", msg);
  }

  if (
    parsed.bundle_version !== "1.0" ||
    !Array.isArray(parsed.type) ||
    !parsed.type.includes("VerifiableCredential") ||
    !parsed.type.includes("BtlProofBundle") ||
    !Array.isArray(parsed["@context"]) ||
    typeof parsed.nonce_b64 !== "string" ||
    typeof parsed.coverage_start_date !== "string" ||
    typeof parsed.submission_class !== "string" ||
    typeof parsed.leaf_index !== "number" ||
    !Number.isSafeInteger(parsed.leaf_index) ||
    parsed.leaf_index < 0 ||
    !Array.isArray(parsed.inclusion_proof_b64) ||
    !isPlainObject(parsed.event) ||
    !isPlainObject(parsed.checkpoint) ||
    !isPlainObject(parsed.proof)
  ) {
    const msg = "Bundle is missing required DM-12 fields (event, checkpoint, inclusion proof, nonce, or VC proof).";
    checks.push({ id: "structure", label: "Bundle structure & safe JSON", status: "fail", detail: msg });
    return failClosed(checks, "INCOMPLETE_BUNDLE", msg);
  }

  const unknownEventKey = hasOnlyAllowedKeys(parsed.event, ALLOWED_EVENT_KEYS);
  if (unknownEventKey !== null) {
    const msg = `Unexpected unknown field '${unknownEventKey}' in CloudEvent envelope.`;
    checks.push({ id: "structure", label: "Bundle structure & safe JSON", status: "fail", detail: msg });
    return failClosed(checks, "UNKNOWN_EVENT_FIELD", msg);
  }

  const unknownCpKey = hasOnlyAllowedKeys(parsed.checkpoint, ALLOWED_CHECKPOINT_KEYS);
  if (unknownCpKey !== null) {
    const msg = `Unexpected unknown field '${unknownCpKey}' in checkpoint object.`;
    checks.push({ id: "structure", label: "Bundle structure & safe JSON", status: "fail", detail: msg });
    return failClosed(checks, "UNKNOWN_CHECKPOINT_FIELD", msg);
  }

  const event = parsed.event as unknown as CloudEventEnvelope;
  const checkpoint = parsed.checkpoint as unknown as CheckpointInfo;
  if (
    event.specversion !== "1.0" ||
    typeof event.id !== "string" ||
    typeof event.type !== "string" ||
    typeof event.source !== "string" ||
    typeof event.subject !== "string" ||
    typeof event.time !== "string" ||
    !isPlainObject(event.data) ||
    !Array.isArray(event.signatures) ||
    typeof checkpoint.origin !== "string" ||
    typeof checkpoint.tree_size !== "number" ||
    !Number.isSafeInteger(checkpoint.tree_size) ||
    checkpoint.tree_size <= 0 ||
    typeof checkpoint.root_hash_b64 !== "string" ||
    typeof checkpoint.timestamp !== "number" ||
    !Number.isSafeInteger(checkpoint.timestamp) ||
    checkpoint.timestamp < 0 ||
    !Array.isArray(checkpoint.extension_lines) ||
    !Array.isArray(checkpoint.witness_cosignatures)
  ) {
    const msg = "CloudEvent or checkpoint block inside bundle is incomplete or malformed.";
    checks.push({ id: "structure", label: "Bundle structure & safe JSON", status: "fail", detail: msg });
    return failClosed(checks, "MALFORMED_BUNDLE_FIELDS", msg);
  }

  checks.push({
    id: "structure",
    label: "Bundle structure & safe JSON",
    status: "pass",
    detail: `DM-12 v1.0 envelope parsed safely (leaf #${parsed.leaf_index} of ${checkpoint.tree_size}).`,
  });

  // 2. BTL:v1 nonce, commitment & holder_pubkey_sha256 binding
  let nonceBytes: Uint8Array;
  try {
    nonceBytes = base64ToBytesStrict(parsed.nonce_b64);
    if (nonceBytes.length !== NONCE_BYTE_LEN) {
      throw new BtlCryptoError("INVALID_NONCE_LENGTH", "Nonce must decode to 32 raw bytes.");
    }
  } catch (err) {
    const msg = err instanceof BtlCryptoError ? err.message : "Invalid nonce base64 encoding.";
    checks.push({ id: "commitment", label: "BTL:v1 commitment & nonce binding", status: "fail", detail: msg });
    return failClosed(checks, "INVALID_NONCE", msg);
  }

  const eventData = event.data;
  const commitment = extractCommitment(eventData);
  if (!commitment || !SHA256_PREFIXED_RE.test(commitment)) {
    const msg = "Event data is missing a valid sha256-prefixed BTL:v1 commitment.";
    checks.push({ id: "commitment", label: "BTL:v1 commitment & nonce binding", status: "fail", detail: msg });
    return failClosed(checks, "INVALID_COMMITMENT", msg);
  }

  const recordDocToCheck = options.recordDoc ?? parsed.record_doc;
  if (recordDocToCheck !== undefined) {
    const ok = await verifyCommitment(
      recordDocToCheck as Uint8Array | Record<string, unknown> | unknown[],
      nonceBytes,
      commitment
    );
    if (!ok) {
      const msg = "Document content and 32-byte nonce do NOT match the logged BTL:v1 commitment.";
      checks.push({ id: "commitment", label: "BTL:v1 commitment & nonce binding", status: "fail", detail: msg });
      return failClosed(checks, "COMMITMENT_MISMATCH", msg);
    }
    checks.push({
      id: "commitment",
      label: "BTL:v1 commitment & nonce binding",
      status: "pass",
      detail: "Document digest + 32-byte nonce reproduce logged BTL:v1 commitment.",
    });
  } else if (options.requireRecordDoc) {
    const msg = "Raw record document is required to recompute BTL:v1 commitment.";
    checks.push({ id: "commitment", label: "BTL:v1 commitment & nonce binding", status: "fail", detail: msg });
    return failClosed(checks, "MISSING_RECORD_DOC", msg);
  } else {
    checks.push({
      id: "commitment",
      label: "BTL:v1 commitment & nonce binding",
      status: "pass",
      detail: "32-byte nonce and sha256 commitment present in bundle (attach document to recompute digest).",
    });
  }

  // Verify holder_pubkey_sha256 binding when both bundle key & event hash exist
  const eventHolderSha =
    typeof eventData.holder_pubkey_sha256 === "string" ? eventData.holder_pubkey_sha256 : null;
  if (typeof parsed.holder_pubkey_b64 === "string" && eventHolderSha) {
    try {
      const computedHolderSha = await computeHolderPubkeySha256(parsed.holder_pubkey_b64);
      if (computedHolderSha !== eventHolderSha) {
        const msg = "Bundle holder_pubkey_b64 does not match logged holder_pubkey_sha256.";
        checks.push({ id: "holder_binding", label: "Holder key commitment binding", status: "fail", detail: msg });
        return failClosed(checks, "HOLDER_KEY_MISMATCH", msg);
      }
      checks.push({
        id: "holder_binding",
        label: "Holder key commitment binding",
        status: "pass",
        detail: "holder_pubkey_b64 SHA-256 matches logged commitment.",
      });
    } catch {
      const msg = "Invalid holder_pubkey_b64 encoding in bundle.";
      checks.push({ id: "holder_binding", label: "Holder key commitment binding", status: "fail", detail: msg });
      return failClosed(checks, "INVALID_HOLDER_KEY", msg);
    }
  }

  // 3. W3C VC 2.0 DataIntegrityProof (eddsa-jcs-2022) on DM-12 bundle
  // Accepts either:
  //   (a) pinned TB-2 log operator key (when TB-2 signs), OR
  //   (b) owning issuer's active pinned "service" key (when TB-1 bundles locally
  //       so nonce N never leaves TB-1, matching btl_dept/adapter.py).
  const issuerId =
    typeof eventData.issuer_id === "string"
      ? eventData.issuer_id
      : event.source.startsWith("urn:btl:dept:")
        ? event.source.slice("urn:btl:dept:".length)
        : "";

  const proofVm =
    typeof parsed.proof.verificationMethod === "string"
      ? parsed.proof.verificationMethod
      : "";
  const proofVmFragment = proofVm.includes("#") ? proofVm.split("#").pop() ?? "" : "";

  let bundleSignerKeyId: string | null = null;
  let bundleSignerPubB64: string | null = null;
  let bundleSignerLabel = "pinned operator key";

  if (proofVmFragment === pinnedKeys.operator.key_id || proofVm === `urn:btl:operator:${pinnedKeys.operator.key_id}#${pinnedKeys.operator.key_id}`) {
    bundleSignerKeyId = pinnedKeys.operator.key_id;
    bundleSignerPubB64 = pinnedKeys.operator.public_key_b64;
  } else if (proofVmFragment && issuerId) {
    const resolvedService = resolveIssuerKey(
      pinnedKeys,
      issuerId,
      proofVmFragment,
      options.keyRegistrySnapshot
    );
    if (
      resolvedService &&
      resolvedService.role === "service" &&
      resolvedService.status !== "revoked"
    ) {
      bundleSignerKeyId = resolvedService.key_id;
      bundleSignerPubB64 = resolvedService.public_key_b64;
      bundleSignerLabel = `pinned issuer service key (${issuerId})`;
    }
  }

  if (!bundleSignerKeyId || !bundleSignerPubB64) {
    const msg =
      "Bundle W3C VC 2.0 proof verificationMethod is not signed by the pinned operator key or the owning issuer's active service key.";
    checks.push({ id: "vc_proof", label: "W3C VC 2.0 proof (eddsa-jcs-2022)", status: "fail", detail: msg });
    return failClosed(checks, "VC_SIGNER_NOT_PINNED", msg);
  }

  let bundleSignerPubBytes: Uint8Array;
  try {
    bundleSignerPubBytes = base64ToBytesStrict(bundleSignerPubB64);
  } catch {
    const msg = "Pinned bundle signer public key is invalid.";
    checks.push({ id: "vc_proof", label: "W3C VC 2.0 proof (eddsa-jcs-2022)", status: "fail", detail: msg });
    return failClosed(checks, "INVALID_OPERATOR_KEY", msg);
  }

  const vcOk = await verifyDataIntegrityProof(parsed, bundleSignerPubBytes);
  if (!vcOk) {
    const msg =
      "Bundle W3C VC 2.0 eddsa-jcs-2022 DataIntegrityProof failed verification (possible tampering or @context injection).";
    checks.push({ id: "vc_proof", label: "W3C VC 2.0 proof (eddsa-jcs-2022)", status: "fail", detail: msg });
    return failClosed(checks, "VC_PROOF_INVALID", msg);
  }
  checks.push({
    id: "vc_proof",
    label: "W3C VC 2.0 proof (eddsa-jcs-2022)",
    status: "pass",
    detail: `Verified with ${bundleSignerLabel} (${bundleSignerKeyId}).`,
  });

  // 4. CloudEvent RFC 8785 Ed25519 signatures + signer policy + revocation-at-leaf_index

  const signatures: SignatureEntry[] = [];
  for (const rawSig of event.signatures) {
    if (
      !isPlainObject(rawSig) ||
      rawSig.alg !== "Ed25519" ||
      typeof rawSig.key_id !== "string" ||
      typeof rawSig.role !== "string" ||
      typeof rawSig.value !== "string"
    ) {
      const msg = "Malformed signature entry inside CloudEvent envelope.";
      checks.push({ id: "event_sigs", label: "Issuer dual/role Ed25519 signatures", status: "fail", detail: msg });
      return failClosed(checks, "MALFORMED_SIGNATURE", msg);
    }
    signatures.push(rawSig as unknown as SignatureEntry);
  }

  try {
    validateSignerPolicy(event.type, signatures);
  } catch (err) {
    const code = err instanceof BtlCryptoError ? err.code : "SIGNER_POLICY_VIOLATION";
    const msg = err instanceof BtlCryptoError ? err.message : "Signer policy check failed.";
    checks.push({ id: "event_sigs", label: "Issuer dual/role Ed25519 signatures", status: "fail", detail: msg });
    return failClosed(checks, code, msg);
  }

  const unsignedEvent: Record<string, unknown> = {};
  for (const key of Object.keys(event)) {
    if (key !== "signatures") {
      unsignedEvent[key] = (event as unknown as Record<string, unknown>)[key];
    }
  }
  const eventSigningBytes = canonicalize(unsignedEvent);
  let suspect = false;

  for (const sig of signatures) {
    const resolved = resolveIssuerKey(pinnedKeys, issuerId, sig.key_id, options.keyRegistrySnapshot);
    if (!resolved) {
      const msg = `Issuer key '${sig.key_id}' is not in pinned public keys for '${issuerId}'.`;
      checks.push({ id: "event_sigs", label: "Issuer dual/role Ed25519 signatures", status: "fail", detail: msg });
      return failClosed(checks, "UNKNOWN_ISSUER_KEY", msg);
    }
    if (resolved.role !== sig.role) {
      const msg = `Signer role '${sig.role}' does not match pinned role '${resolved.role}' for '${sig.key_id}'.`;
      checks.push({ id: "event_sigs", label: "Issuer dual/role Ed25519 signatures", status: "fail", detail: msg });
      return failClosed(checks, "ISSUER_ROLE_MISMATCH", msg);
    }
    if (resolved.status === "revoked") {
      const compIdx = resolved.compromise_start_index ?? null;
      if (compIdx === null || parsed.leaf_index >= compIdx) {
        const msg = `Issuer key '${sig.key_id}' was revoked at or before leaf #${parsed.leaf_index}.`;
        checks.push({ id: "event_sigs", label: "Issuer dual/role Ed25519 signatures", status: "fail", detail: msg });
        return failClosed(checks, "ISSUER_KEY_REVOKED", msg);
      }
      // Pre-compromise historical entry remains verifiable, flagged Suspect (ADR-04)
      suspect = true;
    }

    let sigBytes: Uint8Array;
    let keyBytes: Uint8Array;
    try {
      sigBytes = base64ToBytesStrict(sig.value);
      keyBytes = base64ToBytesStrict(resolved.public_key_b64);
    } catch {
      const msg = `Invalid base64 signature or key bytes for '${sig.key_id}'.`;
      checks.push({ id: "event_sigs", label: "Issuer dual/role Ed25519 signatures", status: "fail", detail: msg });
      return failClosed(checks, "INVALID_SIGNATURE_ENCODING", msg);
    }
    let sigOk = false;
    try {
      sigOk = sigBytes.length === 64 && (await ed.verifyAsync(sigBytes, eventSigningBytes, keyBytes));
    } catch {
      sigOk = false;
    }
    if (!sigOk) {
      const msg = `CloudEvent Ed25519 signature verification failed for '${sig.key_id}'.`;
      checks.push({ id: "event_sigs", label: "Issuer dual/role Ed25519 signatures", status: "fail", detail: msg });
      return failClosed(checks, "EVENT_SIGNATURE_INVALID", msg);
    }
  }

  checks.push({
    id: "event_sigs",
    label: "Issuer dual/role Ed25519 signatures",
    status: suspect ? "warn" : "pass",
    detail: suspect
      ? `${signatures.length} signature(s) valid, but key later revoked (flagged Suspect per ADR-04).`
      : `${signatures.length} distinct role signature(s) verified (${signatures.map((s) => s.role).join(" + ")}).`,
  });

  // 5. RFC 9162 Merkle inclusion proof
  let rootHashBytes: Uint8Array;
  let auditPathBytes: Uint8Array[];
  try {
    rootHashBytes = base64ToBytesStrict(checkpoint.root_hash_b64);
    if (rootHashBytes.length !== HASH_LEN) {
      throw new BtlCryptoError("INVALID_ROOT_HASH", "Checkpoint root hash must be 32 bytes.");
    }
    auditPathBytes = [];
    for (const elem of parsed.inclusion_proof_b64) {
      if (typeof elem !== "string") {
        throw new BtlCryptoError("INVALID_INCLUSION_ELEMENT", "Inclusion proof element must be base64 string.");
      }
      const raw = base64ToBytesStrict(elem);
      if (raw.length !== HASH_LEN) {
        throw new BtlCryptoError("INVALID_INCLUSION_ELEMENT", "Inclusion proof hash must be 32 bytes.");
      }
      auditPathBytes.push(raw);
    }
  } catch (err) {
    const msg = err instanceof BtlCryptoError ? err.message : "Malformed Merkle proof hashes.";
    checks.push({ id: "merkle", label: "RFC 9162 Merkle inclusion proof", status: "fail", detail: msg });
    return failClosed(checks, "MALFORMED_MERKLE_PROOF", msg);
  }

  const leafBytes = canonicalize(event);
  const inclusionOk = await verifyInclusionProof(
    leafBytes,
    parsed.leaf_index,
    checkpoint.tree_size,
    auditPathBytes,
    rootHashBytes
  );
  if (!inclusionOk) {
    const msg = "RFC 9162 inclusion proof does not reconstruct checkpoint root hash.";
    checks.push({ id: "merkle", label: "RFC 9162 Merkle inclusion proof", status: "fail", detail: msg });
    return failClosed(checks, "INCLUSION_PROOF_INVALID", msg);
  }
  checks.push({
    id: "merkle",
    label: "RFC 9162 Merkle inclusion proof",
    status: "pass",
    detail: `Leaf #${parsed.leaf_index} verified inside tree size ${checkpoint.tree_size} (${auditPathBytes.length} sibling hashes).`,
  });

  // 6. Origin pin + >= 2 distinct valid pinned witness C2SP v1.1.0 cosignatures
  if (checkpoint.origin !== pinnedKeys.origin) {
    const msg = `Checkpoint origin '${checkpoint.origin}' does not match pinned origin '${pinnedKeys.origin}'.`;
    checks.push({ id: "witnesses", label: "C2SP v1.1.0 witness quorum (>=2 of 3)", status: "fail", detail: msg });
    return failClosed(checks, "ORIGIN_MISMATCH", msg);
  }
  if (!checkpoint.extension_lines.every((l) => typeof l === "string")) {
    const msg = "Checkpoint extension_lines must contain strings only.";
    checks.push({ id: "witnesses", label: "C2SP v1.1.0 witness quorum (>=2 of 3)", status: "fail", detail: msg });
    return failClosed(checks, "INVALID_EXTENSIONS", msg);
  }

  let verifiedWitnessNames: string[];
  try {
    verifiedWitnessNames = await verifyWitnessQuorum(
      checkpoint.witness_cosignatures,
      pinnedKeys.witnesses,
      checkpoint.origin,
      checkpoint.tree_size,
      rootHashBytes,
      checkpoint.extension_lines,
      {
        expectedBodyTime: checkpoint.timestamp,
        minQuorum: pinnedKeys.min_witness_quorum,
      }
    );
  } catch (err) {
    const msg =
      err instanceof BtlCryptoError
        ? err.message
        : "Witness cosignature quorum check failed.";
    checks.push({ id: "witnesses", label: "C2SP v1.1.0 witness quorum (>=2 of 3)", status: "fail", detail: msg });
    return failClosed(checks, "WITNESS_QUORUM_NOT_MET", msg);
  }

  checks.push({
    id: "witnesses",
    label: "C2SP v1.1.0 witness quorum (>=2 of 3)",
    status: "pass",
    detail: `Verified ${verifiedWitnessNames.length} distinct pinned witnesses: ${verifiedWitnessNames.join(", ")}.`,
  });

  // 7. Checkpoint age & staleness check (ADR-06 configurable STALE_CHECKPOINT_HOURS)
  const checkpointDateUtc = new Date(checkpoint.timestamp * 1000).toISOString().replace(".000Z", "Z");
  const ageSec = Math.max(0, nowSec - checkpoint.timestamp);
  const checkpointAgeHours = Math.round((ageSec / 3600) * 10) / 10;
  const isStale = simulateStale || checkpointAgeHours > staleThresholdHours;

  checks.push({
    id: "freshness",
    label: `Checkpoint freshness (threshold: ${staleThresholdHours}h)`,
    status: isStale ? "warn" : "pass",
    detail: simulateStale
      ? `Simulated Stale Checkpoint (>24h) demo toggle active. Actual age: ${checkpointAgeHours}h.`
      : isStale
        ? `Checkpoint is ${checkpointAgeHours}h old (exceeds ${staleThresholdHours}h threshold). Refresh online to check later revocations.`
        : `Checkpoint is ${checkpointAgeHours}h old (within ${staleThresholdHours}h threshold).`,
  });

  const decisionTime = typeof eventData.decision_time === "string" ? eventData.decision_time : null;
  const submissionTime =
    typeof eventData.submission_time === "string" ? eventData.submission_time : null;
  const recordType = typeof eventData.record_type === "string" ? eventData.record_type : null;
  const recordVersion =
    typeof eventData.record_version === "number" ? eventData.record_version : null;
  const uniquenessTag =
    typeof eventData.uniqueness_tag === "string" ? eventData.uniqueness_tag : null;
  const disputeState =
    typeof eventData.dispute_state === "string" ? eventData.dispute_state : null;

  return {
    verified: true,
    verdict: isStale ? "MATCH_STALE" : "MATCH_BOUNDED",
    headline: isStale ? MATCH_STALE_HEADLINE : MATCH_BOUNDED_HEADLINE,
    reasonCode: null,
    reasonMessage: null,
    checks,
    summary: {
      eventId: event.id,
      eventType: event.type,
      recordRef: event.subject,
      issuerId,
      recordType,
      recordVersion,
      commitment,
      holderPubkeySha256: eventHolderSha,
      uniquenessTag,
      decisionTime,
      submissionTime,
      acceptedAt: event.time,
      submissionClass:
        typeof eventData.submission_class === "string"
          ? eventData.submission_class
          : parsed.submission_class,
      coverageStartDate:
        typeof eventData.coverage_start_date === "string"
          ? eventData.coverage_start_date
          : parsed.coverage_start_date,
      leafIndex: parsed.leaf_index,
      treeSize: checkpoint.tree_size,
      rootHashB64: checkpoint.root_hash_b64,
      origin: checkpoint.origin,
      checkpointTimestamp: checkpoint.timestamp,
      checkpointDateUtc,
      checkpointAgeHours,
      isStale,
      suspect,
      disputeState,
      verifiedWitnessNames,
      signerKeyIds: signatures.map((s) => s.key_id),
      signerRoles: signatures.map((s) => s.role),
      inclusionPathLength: auditPathBytes.length,
    },
    mandatoryOfflineWording: formatMandatoryOfflineWording(checkpointDateUtc),
  };
}
