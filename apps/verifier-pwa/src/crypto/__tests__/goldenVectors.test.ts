import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  base64ToBytesStrict,
  bytesToHex,
  computeC2spKeyId,
  computeCommitment,
  computeHolderPubkeySha256,
  computeUniquenessTag,
  emptyRoot,
  FAIL_CLOSED_HEADLINE,
  formatCheckpointBody,
  formatCosignatureBody,
  formatMandatoryOfflineWording,
  canonicalize,
  canonicalizeJsonString,
  safeParseJson,
  utf8DecodeStrict,
  verifyConsistencyProof,
  verifyCosignatureLine,
  verifyDataIntegrityProof,
  verifyInclusionProof,
  verifyProofBundle,
  verifyWitnessQuorum,
  type PinnedKeyStore,
  type ProofBundleDm12,
} from "../index";

interface GoldenVectors {
  c2sp_v110: {
    checkpoint_text: string;
    cosignature_body: string;
    cosignature_lines: string[];
    origin: string;
    timestamp_unix: number;
  };
  commitment: {
    domain_tag_utf8: string;
    expected_commitment: string;
    holder_pubkey_sha256: string;
    nonce_b64: string;
  };
  hmac_uniqueness_tag: {
    expected_tag: string;
    hmac_secret_b64: string;
    normalized_input: string;
    raw_input: string;
  };
  jcs_canonical_event_utf8: string;
  merkle_rfc9162: {
    consistency_proof_3_7_b64: string[];
    inclusion_proof_0_7_b64: string[];
    leaf_index: number;
    new_size: number;
    old_size: number;
    root_3_b64: string;
    root_7_b64: string;
  };
  pinned_public_keys: {
    approver: string;
    holder: string;
    operator: string;
    preparer: string;
    witnesses: Record<string, { c2sp_key_id_hex: string; public_key_b64: string }>;
  };
  proof_bundle_dm12: ProofBundleDm12;
  vc_document: Record<string, unknown>;
}

const VECTORS_PATH = resolve(process.cwd(), "../../tests/vectors/btl_e4_golden_vectors.json");
const vectors = JSON.parse(readFileSync(VECTORS_PATH, "utf-8")) as GoldenVectors;

function buildGoldenKeyStore(): PinnedKeyStore {
  return {
    schema_version: "1.0",
    synthetic_demo_only: true,
    origin: vectors.c2sp_v110.origin,
    coverage_start_date: "2026-12-30",
    min_witness_quorum: 2,
    operator: {
      key_id: "btl-operator:operator:v1",
      alg: "Ed25519",
      public_key_b64: vectors.pinned_public_keys.operator,
    },
    witnesses: Object.fromEntries(
      Object.entries(vectors.pinned_public_keys.witnesses).map(([name, w]) => [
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
        coverage_start_date: "2026-12-30",
        keys: [
          {
            key_id: "mh-revenue-demo:preparer:v1",
            role: "preparer",
            alg: "Ed25519",
            public_key_b64: vectors.pinned_public_keys.preparer,
            status: "active",
            compromise_start_index: null,
          },
          {
            key_id: "mh-revenue-demo:approver:v1",
            role: "approver",
            alg: "Ed25519",
            public_key_b64: vectors.pinned_public_keys.approver,
            status: "active",
            compromise_start_index: null,
          },
        ],
      },
    },
  };
}

function cloneBundle(): ProofBundleDm12 {
  return JSON.parse(JSON.stringify(vectors.proof_bundle_dm12)) as ProofBundleDm12;
}

describe("Stage E4.1 — Golden Vector Parity (btl_e4_golden_vectors.json)", () => {
  it("matches RFC 8785 JCS canonical event bytes byte-for-byte", () => {
    const out = utf8DecodeStrict(canonicalize(vectors.proof_bundle_dm12.event));
    expect(out).toBe(vectors.jcs_canonical_event_utf8);
  });

  it("produces identical JCS output regardless of object key insertion order", () => {
    const a = { z: 1, a: { d: true, b: null }, m: [3, 2, 1] };
    const b = { m: [3, 2, 1], a: { b: null, d: true }, z: 1 };
    expect(canonicalizeJsonString(a)).toBe(canonicalizeJsonString(b));
  });

  it("matches BTL:v1 holder_pubkey_sha256, HMAC uniqueness tag, and commitment helper", async () => {
    const holderSha = await computeHolderPubkeySha256(vectors.pinned_public_keys.holder);
    expect(holderSha).toBe(vectors.commitment.holder_pubkey_sha256);

    const hmacSecret = base64ToBytesStrict(vectors.hmac_uniqueness_tag.hmac_secret_b64);
    const tag = await computeUniquenessTag(hmacSecret, vectors.hmac_uniqueness_tag.raw_input);
    expect(tag).toBe(vectors.hmac_uniqueness_tag.expected_tag);

    // Deterministic smoke check of BTL:v1 commitment format
    const nonce = base64ToBytesStrict(vectors.commitment.nonce_b64);
    const computed = await computeCommitment({ hello: "world" }, nonce);
    expect(computed).toMatch(/^sha256:[0-9a-f]{64}$/);
    const computed2 = await computeCommitment({ hello: "world" }, nonce);
    expect(computed2).toBe(computed);
  });

  it("matches RFC 9162 inclusion proof (0 -> 7) and dual-root consistency proof (3 -> 7)", async () => {
    const leafBytes = canonicalize(vectors.proof_bundle_dm12.event);
    const root3 = base64ToBytesStrict(vectors.merkle_rfc9162.root_3_b64);
    const root7 = base64ToBytesStrict(vectors.merkle_rfc9162.root_7_b64);
    const incPath = vectors.merkle_rfc9162.inclusion_proof_0_7_b64.map(base64ToBytesStrict);
    const conPath = vectors.merkle_rfc9162.consistency_proof_3_7_b64.map(base64ToBytesStrict);

    expect(
      await verifyInclusionProof(
        leafBytes,
        vectors.merkle_rfc9162.leaf_index,
        vectors.merkle_rfc9162.new_size,
        incPath,
        root7
      )
    ).toBe(true);

    expect(
      await verifyConsistencyProof(
        vectors.merkle_rfc9162.old_size,
        vectors.merkle_rfc9162.new_size,
        root3,
        root7,
        conPath
      )
    ).toBe(true);

    // Empty root boundary check
    const empty = await emptyRoot();
    expect(await verifyConsistencyProof(0, 0, empty, empty, [])).toBe(true);
    expect(await verifyConsistencyProof(0, 7, empty, root7, [])).toBe(true);
    expect(await verifyConsistencyProof(7, 7, root7, root7, [])).toBe(true);
  });

  it("matches C2SP tlog-cosignature v1.1.0 checkpoint text, 5-line body, key IDs, and 2-of-3 quorum", async () => {
    const root7 = base64ToBytesStrict(vectors.merkle_rfc9162.root_7_b64);
    const cpBody = utf8DecodeStrict(
      formatCheckpointBody(vectors.c2sp_v110.origin, 7, root7)
    );
    expect(cpBody).toBe(vectors.c2sp_v110.checkpoint_text);

    const cosigBody = utf8DecodeStrict(
      formatCosignatureBody(vectors.c2sp_v110.timestamp_unix, vectors.c2sp_v110.origin, 7, root7)
    );
    expect(cosigBody).toBe(vectors.c2sp_v110.cosignature_body);

    for (const [name, w] of Object.entries(vectors.pinned_public_keys.witnesses)) {
      const keyId = await computeC2spKeyId(name, base64ToBytesStrict(w.public_key_b64));
      expect(bytesToHex(keyId)).toBe(w.c2sp_key_id_hex);
    }

    const w1 = vectors.pinned_public_keys.witnesses["tb3-witness-1"]!;
    const parsed1 = await verifyCosignatureLine(
      vectors.c2sp_v110.cosignature_lines[0]!,
      "tb3-witness-1",
      base64ToBytesStrict(w1.public_key_b64),
      vectors.c2sp_v110.timestamp_unix,
      vectors.c2sp_v110.origin,
      7,
      root7
    );
    expect(parsed1.timestamp).toBe(vectors.c2sp_v110.timestamp_unix);

    const ks = buildGoldenKeyStore();
    const quorum = await verifyWitnessQuorum(
      vectors.c2sp_v110.cosignature_lines,
      ks.witnesses,
      vectors.c2sp_v110.origin,
      7,
      root7,
      [],
      { expectedBodyTime: vectors.c2sp_v110.timestamp_unix, minQuorum: 2 }
    );
    expect(quorum).toEqual(["tb3-witness-1", "tb3-witness-2"]);
  });

  it("verifies W3C VC 2.0 eddsa-jcs-2022 issuer document proof", async () => {
    const approverPub = base64ToBytesStrict(vectors.pinned_public_keys.approver);
    expect(await verifyDataIntegrityProof(vectors.vc_document, approverPub)).toBe(true);
  });

  it("verifies complete DM-12 proof bundle offline with mandatory wording", async () => {
    const ks = buildGoldenKeyStore();
    const result = await verifyProofBundle(JSON.stringify(vectors.proof_bundle_dm12), {
      pinnedKeys: ks,
      nowSec: vectors.c2sp_v110.timestamp_unix + 60,
    });
    expect(result.verified).toBe(true);
    expect(result.verdict).toBe("MATCH_BOUNDED");
    expect(result.summary?.verifiedWitnessNames).toEqual(["tb3-witness-1", "tb3-witness-2"]);
    expect(result.mandatoryOfflineWording).toBe(
      formatMandatoryOfflineWording(result.summary!.checkpointDateUtc)
    );
  });
});

describe("Stage E4.1 — Negative Crypto, Tamper & Hostile-Input Tests", () => {
  it("rejects duplicate keys, floats, prototype pollution keys, and excessive depth", () => {
    expect(() => safeParseJson('{"a":1,"a":2}')).toThrow(/Duplicate/i);
    expect(() => safeParseJson('{"x":1.0}')).toThrow(/Float/i);
    expect(() => safeParseJson('{"x":1e5}')).toThrow(/Float/i);
    expect(() => safeParseJson('{"__proto__":{"polluted":true}}')).toThrow(/Forbidden/i);
    expect(() => safeParseJson('{"constructor":{}}')).toThrow(/Forbidden/i);
    expect(() => safeParseJson('{"prototype":{}}')).toThrow(/Forbidden/i);
    expect(() => safeParseJson("[[[[[[[1]]]]]]]")).toThrow(/depth/i);
    expect(() => safeParseJson(JSON.stringify({ s: "x".repeat(300) }))).toThrow(/length/i);
  });

  it("rejects tampered leaf byte, flipped commitment, and fake (4->8) / oversized consistency proofs (TEST-39)", async () => {
    const root3 = base64ToBytesStrict(vectors.merkle_rfc9162.root_3_b64);
    const root7 = base64ToBytesStrict(vectors.merkle_rfc9162.root_7_b64);
    const conPath = vectors.merkle_rfc9162.consistency_proof_3_7_b64.map(base64ToBytesStrict);

    // Fake (4 -> 8) consistency proof using (3 -> 7) hashes
    expect(await verifyConsistencyProof(4, 8, root3, root7, conPath)).toBe(false);
    // Equal-size non-empty path
    expect(await verifyConsistencyProof(7, 7, root7, root7, [conPath[0]!])).toBe(false);
    // Oversized path (> 2 * ceil(log2(7)) = 6)
    const oversized = [...conPath, conPath[0]!, conPath[1]!, conPath[2]!];
    expect(await verifyConsistencyProof(3, 7, root3, root7, oversized)).toBe(false);
    // Trailing extra element
    expect(await verifyConsistencyProof(3, 7, root3, root7, [...conPath, root3])).toBe(false);
    // m > n
    expect(await verifyConsistencyProof(7, 3, root7, root3, conPath)).toBe(false);
    // Flipped byte in proof
    const flipped = new Uint8Array(conPath[0]!);
    flipped[0] = (flipped[0]! ^ 0xff) & 0xff;
    expect(await verifyConsistencyProof(3, 7, root3, root7, [flipped, ...conPath.slice(1)])).toBe(
      false
    );

    // Flipped commitment byte in DM-12 bundle
    const ks = buildGoldenKeyStore();
    const tampered = cloneBundle();
    tampered.event.data.record_commitment =
      "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    const res = await verifyProofBundle(JSON.stringify(tampered), {
      pinnedKeys: ks,
      nowSec: vectors.c2sp_v110.timestamp_unix + 10,
    });
    expect(res.verified).toBe(false);
    expect(res.headline).toBe(FAIL_CLOSED_HEADLINE);
  });

  it("rejects 0-of-3, 1-of-3, duplicate witness cosignatures, and relabeled witness name", async () => {
    const ks = buildGoldenKeyStore();
    const root7 = base64ToBytesStrict(vectors.merkle_rfc9162.root_7_b64);

    // 0 witnesses
    const b0 = cloneBundle();
    b0.checkpoint.witness_cosignatures = [];
    await expect(
      verifyWitnessQuorum([], ks.witnesses, vectors.c2sp_v110.origin, 7, root7, [], {
        expectedBodyTime: vectors.c2sp_v110.timestamp_unix,
      })
    ).rejects.toThrow(/at least 2 distinct valid pinned witnesses/i);

    // 1 witness
    await expect(
      verifyWitnessQuorum(
        [vectors.c2sp_v110.cosignature_lines[0]!],
        ks.witnesses,
        vectors.c2sp_v110.origin,
        7,
        root7,
        [],
        { expectedBodyTime: vectors.c2sp_v110.timestamp_unix }
      )
    ).rejects.toThrow(/at least 2 distinct valid pinned witnesses/i);

    // Duplicate witness-1 twice
    await expect(
      verifyWitnessQuorum(
        [vectors.c2sp_v110.cosignature_lines[0]!, vectors.c2sp_v110.cosignature_lines[0]!],
        ks.witnesses,
        vectors.c2sp_v110.origin,
        7,
        root7,
        [],
        { expectedBodyTime: vectors.c2sp_v110.timestamp_unix }
      )
    ).rejects.toThrow(/at least 2 distinct valid pinned witnesses/i);

    // Relabeled witness-1 signature as witness-3
    const relabeled = vectors.c2sp_v110.cosignature_lines[0]!.replace(
      "tb3-witness-1",
      "tb3-witness-3"
    );
    await expect(
      verifyWitnessQuorum(
        [vectors.c2sp_v110.cosignature_lines[0]!, relabeled],
        ks.witnesses,
        vectors.c2sp_v110.origin,
        7,
        root7,
        [],
        { expectedBodyTime: vectors.c2sp_v110.timestamp_unix }
      )
    ).rejects.toThrow(/at least 2 distinct valid pinned witnesses/i);
  });

  it("rejects @context injection and invalid Base58 proofValue on VC 2.0 proof", async () => {
    const approverPub = base64ToBytesStrict(vectors.pinned_public_keys.approver);

    // Context prefix mismatch (injection attack)
    const injected = JSON.parse(JSON.stringify(vectors.vc_document)) as Record<string, unknown>;
    injected["@context"] = [
      "https://evil.example/context",
      "https://www.w3.org/ns/credentials/v2",
      "https://btl.demo/contexts/v1",
    ];
    expect(await verifyDataIntegrityProof(injected, approverPub)).toBe(false);

    // Invalid Base58 (contains '0', 'O', 'I', 'l')
    const badB58 = JSON.parse(JSON.stringify(vectors.vc_document)) as {
      proof: { proofValue: string };
    };
    badB58.proof.proofValue = "z0OIlBADBASE58";
    expect(await verifyDataIntegrityProof(badB58, approverPub)).toBe(false);

    // Missing 'z' multibase prefix
    const noZ = JSON.parse(JSON.stringify(vectors.vc_document)) as {
      proof: { proofValue: string };
    };
    noZ.proof.proofValue = noZ.proof.proofValue.slice(1);
    expect(await verifyDataIntegrityProof(noZ, approverPub)).toBe(false);
  });

  it("flags stale checkpoint (>24h) and supports live simulateStale toggle without failing crypto", async () => {
    const ks = buildGoldenKeyStore();
    const resAgeStale = await verifyProofBundle(JSON.stringify(vectors.proof_bundle_dm12), {
      pinnedKeys: ks,
      nowSec: vectors.c2sp_v110.timestamp_unix + 25 * 3600,
    });
    expect(resAgeStale.verified).toBe(true);
    expect(resAgeStale.verdict).toBe("MATCH_STALE");
    expect(resAgeStale.summary?.isStale).toBe(true);

    const resSimulated = await verifyProofBundle(JSON.stringify(vectors.proof_bundle_dm12), {
      pinnedKeys: ks,
      nowSec: vectors.c2sp_v110.timestamp_unix + 60,
      simulateStale: true,
    });
    expect(resSimulated.verified).toBe(true);
    expect(resSimulated.verdict).toBe("MATCH_STALE");
    expect(resSimulated.summary?.isStale).toBe(true);
  });

  it("rejects extra unknown keys and post-compromise revoked issuer keys, flags pre-compromise Suspect", async () => {
    const ks = buildGoldenKeyStore();
    const extra = { ...cloneBundle(), unexpected_extra: "bad" };
    const resExtra = await verifyProofBundle(JSON.stringify(extra), {
      pinnedKeys: ks,
      nowSec: vectors.c2sp_v110.timestamp_unix + 10,
    });
    expect(resExtra.verified).toBe(false);
    expect(resExtra.reasonCode).toBe("UNKNOWN_BUNDLE_FIELD");

    // Key revoked at leaf_index 0 -> FAIL CLOSED
    const ksRevokedAt0 = buildGoldenKeyStore();
    ksRevokedAt0.issuers["mh-revenue-demo"]!.keys[0]!.status = "revoked";
    ksRevokedAt0.issuers["mh-revenue-demo"]!.keys[0]!.compromise_start_index = 0;
    const resRevoked = await verifyProofBundle(JSON.stringify(vectors.proof_bundle_dm12), {
      pinnedKeys: ksRevokedAt0,
      nowSec: vectors.c2sp_v110.timestamp_unix + 10,
    });
    expect(resRevoked.verified).toBe(false);
    expect(resRevoked.reasonCode).toBe("ISSUER_KEY_REVOKED");

    // Key revoked at leaf_index 5 (bundle is leaf 0 < 5) -> PASS + Suspect flag (ADR-04)
    const ksRevokedLater = buildGoldenKeyStore();
    ksRevokedLater.issuers["mh-revenue-demo"]!.keys[0]!.status = "revoked";
    ksRevokedLater.issuers["mh-revenue-demo"]!.keys[0]!.compromise_start_index = 5;
    const resSuspect = await verifyProofBundle(JSON.stringify(vectors.proof_bundle_dm12), {
      pinnedKeys: ksRevokedLater,
      nowSec: vectors.c2sp_v110.timestamp_unix + 10,
    });
    expect(resSuspect.verified).toBe(true);
    expect(resSuspect.summary?.suspect).toBe(true);
  });

  it("rejects unpinned or cross-org bundle verificationMethod and accepts owning issuer active service key", async () => {
    // Reject spoofed verificationMethod pointing to an unpinned key
    const ks = buildGoldenKeyStore();
    const unpinnedVm = cloneBundle();
    unpinnedVm.proof.verificationMethod = "urn:btl:dept:mh-land-demo#mh-land-demo:service:v1";
    const resUnpinned = await verifyProofBundle(JSON.stringify(unpinnedVm), {
      pinnedKeys: ks,
      nowSec: vectors.c2sp_v110.timestamp_unix + 10,
    });
    expect(resUnpinned.verified).toBe(false);
    expect(resUnpinned.reasonCode).toBe("VC_SIGNER_NOT_PINNED");

    // Reject preparer role key attempting to impersonate bundle service wrapper
    const prepVm = cloneBundle();
    prepVm.proof.verificationMethod =
      "urn:btl:operator:mh-revenue-demo:preparer:v1#mh-revenue-demo:preparer:v1";
    const resPrep = await verifyProofBundle(JSON.stringify(prepVm), {
      pinnedKeys: ks,
      nowSec: vectors.c2sp_v110.timestamp_unix + 10,
    });
    expect(resPrep.verified).toBe(false);
    expect(resPrep.reasonCode).toBe("VC_SIGNER_NOT_PINNED");

    // Verify owning issuer active service key path (matches real TB-1 adapter.py)
    const ksWithService = buildGoldenKeyStore();
    ksWithService.issuers["mh-revenue-demo"]!.keys.push({
      key_id: "mh-revenue-demo:service:v1",
      role: "service",
      alg: "Ed25519",
      public_key_b64: vectors.pinned_public_keys.operator,
      status: "active",
      compromise_start_index: null,
    });
    const svcSigned = cloneBundle();
    svcSigned.proof.verificationMethod =
      "urn:btl:operator:mh-revenue-demo:service:v1#mh-revenue-demo:service:v1";
    // Changing verificationMethod alters proofConfig hash, so signature must fail cleanly (VC_PROOF_INVALID)
    // proving the service key was resolved and cryptographically checked rather than bypassed.
    const resSvcCheck = await verifyProofBundle(JSON.stringify(svcSigned), {
      pinnedKeys: ksWithService,
      nowSec: vectors.c2sp_v110.timestamp_unix + 10,
    });
    expect(resSvcCheck.verified).toBe(false);
    expect(resSvcCheck.reasonCode).toBe("VC_PROOF_INVALID");
  });

  it("Phase 1: runs all 8 independent stages without short-circuiting while remaining fail-closed", async () => {
    const ks = buildGoldenKeyStore();
    const tampered = cloneBundle();
    tampered.event.data.record_commitment =
      "sha256:0000000000000000000000000000000000000000000000000000000000000000";

    const res = await verifyProofBundle(JSON.stringify(tampered), {
      pinnedKeys: ks,
      nowSec: vectors.c2sp_v110.timestamp_unix + 300,
    });

    expect(res.verified).toBe(false);
    expect(res.verdict).toBe("NOT_VERIFIED");
    const byId = Object.fromEntries(res.checks.map((c) => [c.id, c.status]));
    expect(Object.keys(byId)).toEqual(
      expect.arrayContaining([
        "structure",
        "commitment",
        "holder_binding",
        "vc_proof",
        "event_sigs",
        "merkle",
        "witnesses",
        "freshness",
      ])
    );
    expect(byId.structure).toBe("pass");
    expect(byId.commitment).toBe("pass");
    expect(byId.holder_binding).toBe("pass");
    expect(byId.vc_proof).toBe("fail");
    expect(byId.event_sigs).toBe("fail");
    expect(byId.merkle).toBe("fail");
    expect(byId.witnesses).toBe("pass");
    expect(byId.freshness).toBe("pass");
  });

  it("Phase 1: verifies matching recordDoc and fails closed with COMMITMENT_MISMATCH on mismatch", async () => {
    const ks = buildGoldenKeyStore();
    const okRes = await verifyProofBundle(JSON.stringify(vectors.proof_bundle_dm12), {
      pinnedKeys: ks,
      nowSec: vectors.c2sp_v110.timestamp_unix + 300,
      recordDoc: vectors.vc_document,
    });
    expect(okRes.verified).toBe(true);
    expect(okRes.verdict).toBe("MATCH_BOUNDED");

    const badDoc = JSON.parse(JSON.stringify(vectors.vc_document)) as {
      credentialSubject: { syntheticClaims: { band: string } };
    };
    badDoc.credentialSubject.syntheticClaims.band = "TAMPERED_BAND";
    const badRes = await verifyProofBundle(JSON.stringify(vectors.proof_bundle_dm12), {
      pinnedKeys: ks,
      nowSec: vectors.c2sp_v110.timestamp_unix + 300,
      recordDoc: badDoc,
    });
    expect(badRes.verified).toBe(false);
    expect(badRes.reasonCode).toBe("COMMITMENT_MISMATCH");
    // Later independent stages must still have executed
    expect(badRes.checks.find((c) => c.id === "vc_proof")?.status).toBe("pass");
    expect(badRes.checks.find((c) => c.id === "merkle")?.status).toBe("pass");
    expect(badRes.checks.find((c) => c.id === "witnesses")?.status).toBe("pass");
  });

  it("Phase 1: distinguishes missing/unlogged proof and 1-of-3 witness sample fixtures with valid outer VC proofs", async () => {
    const { getUnloggedMissingProofBundle, getSingleWitnessBundle, GOLDEN_TEST_KEYSTORE } =
      await import("../../samples/goldenSamples");

    const missingRes = await verifyProofBundle(JSON.stringify(getUnloggedMissingProofBundle()), {
      pinnedKeys: GOLDEN_TEST_KEYSTORE,
      nowSec: vectors.c2sp_v110.timestamp_unix + 300,
    });
    expect(missingRes.verified).toBe(false);
    expect(missingRes.reasonCode).toMatch(/MISSING_INCLUSION_PROOF|INCLUSION_PROOF_INVALID/);
    expect(missingRes.checks.find((c) => c.id === "vc_proof")?.status).toBe("pass");
    expect(missingRes.checks.find((c) => c.id === "event_sigs")?.status).toBe("pass");
    expect(missingRes.checks.find((c) => c.id === "merkle")?.status).toBe("fail");

    const witnessRes = await verifyProofBundle(JSON.stringify(getSingleWitnessBundle()), {
      pinnedKeys: GOLDEN_TEST_KEYSTORE,
      nowSec: vectors.c2sp_v110.timestamp_unix + 300,
    });
    expect(witnessRes.verified).toBe(false);
    expect(witnessRes.reasonCode).toBe("WITNESS_QUORUM_NOT_MET");
    expect(witnessRes.checks.find((c) => c.id === "vc_proof")?.status).toBe("pass");
    expect(witnessRes.checks.find((c) => c.id === "event_sigs")?.status).toBe("pass");
    expect(witnessRes.checks.find((c) => c.id === "merkle")?.status).toBe("pass");
    expect(witnessRes.checks.find((c) => c.id === "witnesses")?.status).toBe("fail");
  });
});
