/**
 * Shared strict types for the BTL offline-first verifier core (Stage E4.1).
 * Pure types — zero network or DOM dependencies.
 */

export interface PinnedIssuerKey {
  key_id: string;
  role: string;
  alg: "Ed25519";
  public_key_b64: string;
  status?: "active" | "rotated" | "revoked";
  compromise_start_index?: number | null;
}

export interface PinnedIssuer {
  org_id: string;
  service_id?: string;
  coverage_start_date: string;
  allowed_event_types?: string[];
  keys: PinnedIssuerKey[];
}

export interface PinnedWitness {
  witness_name: string;
  key_id?: string;
  c2sp_key_id_hex?: string;
  public_key_b64: string;
}

export interface PinnedKeyStore {
  schema_version: string;
  synthetic_demo_only: boolean;
  origin: string;
  log_id?: string;
  coverage_start_date: string;
  min_witness_quorum: number;
  operator: {
    key_id: string;
    alg: "Ed25519";
    public_key_b64: string;
  };
  witnesses: Record<string, PinnedWitness>;
  issuers: Record<string, PinnedIssuer>;
}

export interface SignatureEntry {
  alg: "Ed25519";
  key_id: string;
  role: string;
  value: string;
}

export interface CloudEventEnvelope {
  specversion: "1.0";
  id: string;
  type: string;
  source: string;
  subject: string;
  time: string;
  datacontenttype: string;
  data: Record<string, unknown>;
  signatures: SignatureEntry[];
}

export interface CheckpointInfo {
  origin: string;
  tree_size: number;
  root_hash_b64: string;
  timestamp: number;
  extension_lines: string[];
  witness_cosignatures: string[];
  verified_witness_count?: number;
}

export interface DataIntegrityProof {
  "@context"?: string | string[];
  type: string;
  cryptosuite: string;
  verificationMethod: string;
  proofPurpose: string;
  created: string;
  proofValue: string;
}

export interface ProofBundleDm12 {
  "@context": string[];
  id: string;
  type: string[];
  issuer: string;
  bundle_version: string;
  coverage_start_date: string;
  submission_class: string;
  nonce_b64: string;
  event: CloudEventEnvelope;
  leaf_index: number;
  inclusion_proof_b64: string[];
  checkpoint: CheckpointInfo;
  holder_pubkey_b64?: string;
  record_doc?: unknown;
  proof: DataIntegrityProof;
}

export interface KeyRegistrySnapshotEntry {
  key_id: string;
  org_id: string;
  role: string;
  public_key_b64: string;
  status: "active" | "rotated" | "revoked";
  compromise_start_index?: number | null;
}

export type CheckStatus = "pass" | "fail" | "warn" | "skip";

export interface VerificationCheck {
  id: string;
  label: string;
  status: CheckStatus;
  detail: string;
}

export type VerificationVerdict =
  | "MATCH_BOUNDED"
  | "MATCH_STALE"
  | "NOT_VERIFIED";

export interface VerifyBundleOptions {
  pinnedKeys: PinnedKeyStore;
  /** Current reference time in POSIX seconds (defaults to Math.floor(Date.now() / 1000)). */
  nowSec?: number;
  /** Staleness threshold in hours (ADR-06 default: 24). */
  staleThresholdHours?: number;
  /** Demo override toggle (ADR-06 / FS-12): marks checkpoint stale without altering crypto proof. */
  simulateStale?: boolean;
  /** True when evaluating a bundled test fixture against its pinned reference clock. */
  isPinnedReferenceClock?: boolean;
  /** Optional raw record document bytes/object to verify BTL:v1 commitment against. */
  recordDoc?: Uint8Array | Record<string, unknown> | unknown[];
  /** Optional verified key registry snapshot overriding active/revoked status at leaf_index. */
  keyRegistrySnapshot?: KeyRegistrySnapshotEntry[];
  /** Allow skipping record_doc digest match when only bundle envelope is presented (default: false -> check if recordDoc present or vc_document present). */
  requireRecordDoc?: boolean;
}

export interface VerifiedSummary {
  eventId: string;
  eventType: string;
  recordRef: string;
  issuerId: string;
  recordType: string | null;
  recordVersion: number | null;
  commitment: string | null;
  holderPubkeySha256: string | null;
  uniquenessTag: string | null;
  decisionTime: string | null;
  submissionTime: string | null;
  acceptedAt: string | null;
  submissionClass: string;
  coverageStartDate: string;
  leafIndex: number;
  treeSize: number;
  rootHashB64: string;
  origin: string;
  checkpointTimestamp: number;
  checkpointDateUtc: string;
  checkpointAgeHours: number;
  isStale: boolean;
  isPinnedReferenceClock: boolean;
  isSimulatedStale: boolean;
  staleThresholdHours: number;
  suspect: boolean;
  disputeState: string | null;
  verifiedWitnessNames: string[];
  signerKeyIds: string[];
  signerRoles: string[];
  inclusionPathLength: number;
}

export interface VerificationResult {
  verified: boolean;
  verdict: VerificationVerdict;
  headline: string;
  reasonCode: string | null;
  reasonMessage: string | null;
  checks: VerificationCheck[];
  summary: VerifiedSummary | null;
  /** Exact mandatory offline wording (D6 v2) populated for matched results. */
  mandatoryOfflineWording: string | null;
}

export class BtlCryptoError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "BtlCryptoError";
    this.code = code;
  }
}
