"""Stage E1 Merkle tree tests: TEST-17 (oracle parity) and TEST-39 (adversarial consistency).

Never hardcode RFC 9162 hex digests from memory. Parity is verified against an
independent naive recursive MTH(D[0:n]) oracle implementing RFC 9162 §2.1.1.
"""

from __future__ import annotations

import hashlib
import math
import random

import pytest
from packages.btl_crypto.merkle import (
    EMPTY_ROOT,
    MerkleTree,
    largest_power_of_2_less_than,
    leaf_hash,
    node_hash,
    verify_consistency_proof,
    verify_inclusion_proof,
)


def _naive_mth(leaves: list[bytes]) -> bytes:
    """Independent naive recursive RFC 9162 §2.1.1 MTH(D_n) oracle."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1
    while k * 2 < n:
        k *= 2
    return hashlib.sha256(
        b"\x01" + _naive_mth(leaves[:k]) + _naive_mth(leaves[k:])
    ).digest()


def _flip_first_bit(digest: bytes) -> bytes:
    return bytes([digest[0] ^ 0x01]) + digest[1:]


def test_domain_separation_and_empty_root() -> None:
    payload = b"btl-leaf"
    lh = leaf_hash(payload)
    assert lh == hashlib.sha256(b"\x00" + payload).digest()
    assert lh != hashlib.sha256(payload).digest()

    nh = node_hash(lh, lh)
    assert nh == hashlib.sha256(b"\x01" + lh + lh).digest()
    assert nh != hashlib.sha256(lh + lh).digest()
    assert hashlib.sha256(b"").digest() == EMPTY_ROOT


@pytest.mark.parametrize(
    ("n", "expected"),
    [
        (2, 1),
        (3, 2),
        (4, 2),
        (5, 4),
        (7, 4),
        (8, 4),
        (9, 8),
        (16, 8),
        (17, 16),
        (1000, 512),
        (1024, 512),
    ],
)
def test_largest_power_of_2_less_than(n: int, expected: int) -> None:
    assert largest_power_of_2_less_than(n) == expected


@pytest.mark.parametrize("bad_n", [0, 1, -5, True, False])
def test_largest_power_of_2_rejects_invalid(bad_n: int) -> None:
    with pytest.raises(ValueError):
        largest_power_of_2_less_than(bad_n)


def test_test17_oracle_parity_n_0_to_32() -> None:
    """TEST-17: MerkleTree matches naive MTH oracle for all n=0..32 and all pairs 0<=m<=n."""
    all_leaves = [f"event-{i:04d}".encode() for i in range(32)]
    tree = MerkleTree()
    roots: list[bytes] = [tree.root()]
    assert roots[0] == _naive_mth([])

    for n in range(1, 33):
        idx = tree.append(all_leaves[n - 1])
        assert idx == n - 1
        assert tree.size == n
        current_root = tree.root()
        assert current_root == _naive_mth(all_leaves[:n])
        roots.append(current_root)

        # Every leaf inclusion proof in tree of size n must verify
        max_inc_len = 0 if n == 1 else math.ceil(math.log2(n))
        for leaf_idx in range(n):
            proof = tree.inclusion_proof(leaf_idx, n)
            assert len(proof) <= max_inc_len
            assert verify_inclusion_proof(
                all_leaves[leaf_idx], leaf_idx, n, proof, current_root
            )
            # Single-byte leaf flip must fail inclusion
            tampered_leaf = bytes([all_leaves[leaf_idx][0] ^ 0xFF]) + all_leaves[leaf_idx][1:]
            assert not verify_inclusion_proof(
                tampered_leaf, leaf_idx, n, proof, current_root
            )

        # Every consistency proof pair (m, n) with 0 <= m <= n must verify
        for m in range(n + 1):
            cproof = tree.consistency_proof(m, n)
            assert verify_consistency_proof(m, n, roots[m], current_root, cproof)
            if m < n and cproof:
                # Truncated proof must fail
                assert not verify_consistency_proof(
                    m, n, roots[m], current_root, cproof[:-1]
                )
                # Flipping any hash in proof must fail
                flipped = list(cproof)
                flipped[0] = _flip_first_bit(flipped[0])
                assert not verify_consistency_proof(
                    m, n, roots[m], current_root, flipped
                )


def test_test17_rfc9162_seven_leaf_shape_and_reordered_tree() -> None:
    """TEST-17: 7-leaf shape (RFC 9162 §2.1.5) and reordered/truncated tree failures."""
    leaves = [f"leaf-{i}".encode() for i in range(7)]
    tree = MerkleTree()
    roots = [tree.root()]
    for leaf in leaves:
        tree.append(leaf)
        roots.append(tree.root())

    # Exact structural decomposition for 7 leaves: k = 4, split [0..3] and [4..6]
    # [4..6] has k = 2, split [4..5] and [6]
    a = leaf_hash(leaves[0])
    b = leaf_hash(leaves[1])
    c = leaf_hash(leaves[2])
    d = leaf_hash(leaves[3])
    e = leaf_hash(leaves[4])
    f = leaf_hash(leaves[5])
    g = leaf_hash(leaves[6])
    ab = node_hash(a, b)
    cd = node_hash(c, d)
    ef = node_hash(e, f)
    abcd = node_hash(ab, cd)
    efg = node_hash(ef, g)
    expected_root_7 = node_hash(abcd, efg)
    assert tree.root() == expected_root_7

    # Audit path length for leaf 0 in 7-leaf tree is 3: [b, cd, efg]
    path_0 = tree.inclusion_proof(0, 7)
    assert path_0 == [b, cd, efg]
    # Audit path for leaf 6 in 7-leaf tree is 2: [ef, abcd]
    path_6 = tree.inclusion_proof(6, 7)
    assert path_6 == [ef, abcd]
    # Consistency proof 3 -> 7: SUBPROOF(3, D_7, true) = [c, d, ab, efg]
    cproof_3_7 = tree.consistency_proof(3, 7)
    assert cproof_3_7 == [c, d, ab, efg]
    assert verify_consistency_proof(3, 7, roots[3], roots[7], cproof_3_7)

    # Reordered tree must fail consistency proof against original prefix root
    reordered = MerkleTree()
    for leaf in reversed(leaves):
        reordered.append(leaf)
    assert not verify_consistency_proof(
        3, 7, roots[3], reordered.root(), cproof_3_7
    )


def test_test17_large_tree_1000_randomized_spot_checks() -> None:
    """TEST-17: n=1000 randomized inclusion and consistency spot-checks."""
    rng = random.Random(202704)  # noqa: S311 — deterministic test index sampler
    leaves = [f"rec-{i:05d}".encode() for i in range(1000)]
    tree = MerkleTree()
    checkpoints: dict[int, bytes] = {0: tree.root()}
    sample_sizes = {1, 2, 3, 7, 16, 63, 64, 127, 256, 511, 512, 777, 999, 1000}

    for i, leaf in enumerate(leaves, start=1):
        tree.append(leaf)
        if i in sample_sizes:
            checkpoints[i] = tree.root()

    root_1000 = tree.root()
    # Check 30 random leaf inclusion proofs against n=1000
    for idx in rng.sample(range(1000), 30):
        path = tree.inclusion_proof(idx, 1000)
        assert len(path) <= math.ceil(math.log2(1000))
        assert verify_inclusion_proof(leaves[idx], idx, 1000, path, root_1000)

    # Check consistency proofs from every sampled checkpoint to 1000
    for old_size, old_root in checkpoints.items():
        cproof = tree.consistency_proof(old_size, 1000)
        assert verify_consistency_proof(old_size, 1000, old_root, root_1000, cproof)


def test_inclusion_proof_bounds_and_invalid_inputs() -> None:
    tree = MerkleTree()
    for i in range(5):
        tree.append(f"d-{i}".encode())
    root = tree.root()
    proof = tree.inclusion_proof(2, 5)

    assert not verify_inclusion_proof(b"d-2", -1, 5, proof, root)
    assert not verify_inclusion_proof(b"d-2", 5, 5, proof, root)
    assert not verify_inclusion_proof(b"d-2", 0, 0, [], EMPTY_ROOT)
    assert not verify_inclusion_proof(b"d-2", 2, 5, [*proof, b"\x00" * 32], root)
    assert not verify_inclusion_proof(b"d-2", 2, 5, [b"\x00" * 31], root)
    assert not verify_inclusion_proof(b"d-2", 2, 5, proof, b"\x00" * 31)
    assert not verify_inclusion_proof(b"d-2", True, 5, proof, root)


def test_test39_adversarial_consistency_proof_regressions() -> None:
    """TEST-39: Adversarial RFC 9162 dual-root consistency attacks must all fail."""
    tree = MerkleTree()
    roots: list[bytes] = [tree.root()]
    for i in range(8):
        tree.append(f"btl-{i}".encode())
        roots.append(tree.root())

    valid_3_7 = tree.consistency_proof(3, 7)

    # (a) Simplified fake path (4, 8, [old_root, 0x00*32, 0x00*32])
    assert not verify_consistency_proof(
        4, 8, roots[4], roots[8], [roots[4], b"\x00" * 32, b"\x00" * 32]
    )
    # Also fake single-element (4, 8, [old_root])
    assert not verify_consistency_proof(4, 8, roots[4], roots[8], [roots[4]])

    # (b) Relabeled (3 -> 7) proof presented as (3 -> 8) and (4 -> 7)
    assert not verify_consistency_proof(3, 8, roots[3], roots[8], valid_3_7)
    assert not verify_consistency_proof(4, 7, roots[4], roots[7], valid_3_7)

    # (c) Equal-size non-empty path (4 -> 4, [h]) or mismatched roots
    assert not verify_consistency_proof(4, 4, roots[4], roots[4], [b"\x00" * 32])
    assert not verify_consistency_proof(4, 4, roots[4], _flip_first_bit(roots[4]), [])

    # (d) first_size > second_size and negative sizes and zero with non-empty path
    assert not verify_consistency_proof(7, 3, roots[7], roots[3], [])
    assert not verify_consistency_proof(-1, 4, roots[0], roots[4], [])
    assert not verify_consistency_proof(0, 4, EMPTY_ROOT, roots[4], [b"\x00" * 32])
    assert not verify_consistency_proof(0, 4, _flip_first_bit(EMPTY_ROOT), roots[4], [])

    # (e) Oversized path len > 2 * ceil(log2(second_size))
    max_len_8 = 2 * math.ceil(math.log2(8))
    assert not verify_consistency_proof(
        4, 8, roots[4], roots[8], [b"\x00" * 32] * (max_len_8 + 1)
    )

    # (f) Trailing garbage hash element appended to valid proof
    assert not verify_consistency_proof(
        3, 7, roots[3], roots[7], [*valid_3_7, b"\xaa" * 32]
    )

    # (g) Flipped bit in old_root or new_root
    assert not verify_consistency_proof(
        3, 7, _flip_first_bit(roots[3]), roots[7], valid_3_7
    )
    assert not verify_consistency_proof(
        3, 7, roots[3], _flip_first_bit(roots[7]), valid_3_7
    )
    # Valid baseline still passes
    assert verify_consistency_proof(3, 7, roots[3], roots[7], valid_3_7)
