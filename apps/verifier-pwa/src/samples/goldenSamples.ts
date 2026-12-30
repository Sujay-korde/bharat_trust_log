import goldenRaw from "./goldenVectorFixture.json";
import type { PinnedKeyStore, ProofBundleDm12 } from "../crypto/types";

export const GOLDEN_TIMESTAMP_UNIX: number = goldenRaw.c2sp_v110.timestamp_unix;
export const GOLDEN_ORIGIN: string = goldenRaw.c2sp_v110.origin;
export const GOLDEN_VC_DOCUMENT: Record<string, unknown> = goldenRaw.vc_document as Record<
  string,
  unknown
>;

/**
 * Public keys ONLY matching tests/vectors/btl_e4_golden_vectors.json.
 * Used exclusively when the user explicitly selects the bundled Golden Vector Sample.
 * Live demo bundles always verify against src/config/pinnedKeys.json.
 */
export const GOLDEN_TEST_KEYSTORE: PinnedKeyStore = {
  schema_version: "1.0",
  synthetic_demo_only: true,
  origin: goldenRaw.c2sp_v110.origin,
  log_id: "btl-e4-golden-vector",
  coverage_start_date: "2026-12-30",
  min_witness_quorum: 2,
  operator: {
    key_id: "btl-operator:operator:v1",
    alg: "Ed25519",
    public_key_b64: goldenRaw.pinned_public_keys.operator,
  },
  witnesses: Object.fromEntries(
    Object.entries(goldenRaw.pinned_public_keys.witnesses).map(([name, w]) => [
      name,
      {
        witness_name: name,
        c2sp_key_id_hex: w.c2sp_key_id_hex,
        public_key_b64: w.public_key_b64,
      },
    ])
  ),
  issuers: {
    "mh-revenue-demo": {
      org_id: "mh-revenue-demo",
      service_id: "tb1-rev",
      coverage_start_date: "2026-12-30",
      keys: [
        {
          key_id: "mh-revenue-demo:preparer:v1",
          role: "preparer",
          alg: "Ed25519",
          public_key_b64: goldenRaw.pinned_public_keys.preparer,
          status: "active",
          compromise_start_index: null,
        },
        {
          key_id: "mh-revenue-demo:approver:v1",
          role: "approver",
          alg: "Ed25519",
          public_key_b64: goldenRaw.pinned_public_keys.approver,
          status: "active",
          compromise_start_index: null,
        },
      ],
    },
  },
};

export function getGoldenSampleBundle(): ProofBundleDm12 {
  return JSON.parse(JSON.stringify(goldenRaw.proof_bundle_dm12)) as ProofBundleDm12;
}

export function getTamperedCommitmentBundle(): ProofBundleDm12 {
  const b = getGoldenSampleBundle();
  b.event.data.record_commitment =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";
  return b;
}

export function getUnloggedMissingProofBundle(): Record<string, unknown> {
  const b = getGoldenSampleBundle() as unknown as Record<string, unknown>;
  b.inclusion_proof_b64 = [];
  const cp = b.checkpoint as Record<string, unknown>;
  cp.witness_cosignatures = [];
  return b;
}

export function getSingleWitnessBundle(): ProofBundleDm12 {
  const b = getGoldenSampleBundle();
  b.checkpoint.witness_cosignatures = b.checkpoint.witness_cosignatures.slice(0, 1);
  return b;
}
