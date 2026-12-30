"""RFC 9162 Merkle tree, inclusion proofs, and full dual-root consistency verifier.

Implements exact RFC 9162 §2.1.1-§2.1.4:
- ``MTH({}) = SHA-256(b"")``
- ``leaf_hash(d) = SHA-256(0x00 || d)``
- ``node_hash(l, r) = SHA-256(0x01 || l || r)``
- ``PATH(m, D_n)`` inclusion proof generation and verification
- ``SUBPROOF(m, D_n, true)`` consistency proof generation and full dual-root
  (``fr`` and ``sr``) verification per RFC 9162 §2.1.4.2.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
from collections.abc import Sequence
from typing import Final

from packages.btl_crypto.errors import MerkleProofError

HASH_LEN: Final[int] = 32
_LEAF_PREFIX: Final[bytes] = b"\x00"
_NODE_PREFIX: Final[bytes] = b"\x01"

EMPTY_ROOT: Final[bytes] = hashlib.sha256(b"").digest()


def _is_strict_int(value: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def leaf_hash(data: bytes) -> bytes:
    """Compute RFC 9162 domain-separated leaf hash: ``SHA-256(0x00 || data)``."""
    if not isinstance(data, bytes):
        raise MerkleProofError(code="INVALID_LEAF_BYTES", message="Leaf data must be bytes.")
    return hashlib.sha256(_LEAF_PREFIX + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    """Compute RFC 9162 domain-separated interior hash: ``SHA-256(0x01 || left || right)``."""
    if (
        not isinstance(left, bytes)
        or not isinstance(right, bytes)
        or len(left) != HASH_LEN
        or len(right) != HASH_LEN
    ):
        raise MerkleProofError(
            code="INVALID_NODE_HASH",
            message="Interior node inputs must be 32-byte digests.",
        )
    return hashlib.sha256(_NODE_PREFIX + left + right).digest()


def largest_power_of_2_less_than(n: int) -> int:
    """Return the largest power of 2 strictly less than ``n`` (``n >= 2``) in O(1)."""
    if not _is_strict_int(n) or n < 2:
        raise MerkleProofError(
            code="INVALID_TREE_SIZE",
            message="Tree size must be an integer >= 2.",
        )
    return 1 << ((n - 1).bit_length() - 1)


def _is_power_of_2(n: int) -> bool:
    return n > 0 and (n & (n - 1)) == 0


class MerkleTree:
    """Pure in-memory append-only RFC 9162 Merkle tree (zero DB/network coupling)."""

    def __init__(self, initial_leaves: Sequence[bytes] = ()) -> None:
        self._leaf_hashes: list[bytes] = []
        self._cache: dict[tuple[int, int], bytes] = {}
        for item in initial_leaves:
            self.append(item)

    @property
    def size(self) -> int:
        """Return current number of leaves in the tree."""
        return len(self._leaf_hashes)

    @property
    def leaf_hashes(self) -> tuple[bytes, ...]:
        """Return an immutable snapshot of domain-separated leaf hashes."""
        return tuple(self._leaf_hashes)

    def append(self, leaf_bytes: bytes) -> int:
        """Append raw leaf bytes (hashed with ``0x00`` prefix) and return leaf index."""
        digest = leaf_hash(leaf_bytes)
        idx = len(self._leaf_hashes)
        self._leaf_hashes.append(digest)
        return idx

    def _mth(self, start: int, end: int) -> bytes:
        """Compute ``MTH(D[start:end])`` with caching for aligned subtrees."""
        length = end - start
        if length == 0:
            return EMPTY_ROOT
        if length == 1:
            return self._leaf_hashes[start]
        key = (start, end)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        k = largest_power_of_2_less_than(length)
        digest = node_hash(self._mth(start, start + k), self._mth(start + k, end))
        # Cache aligned complete power-of-2 ranges to keep repeated proofs fast
        if _is_power_of_2(length) and (start % length == 0):
            self._cache[key] = digest
        return digest

    def root(self, tree_size: int | None = None) -> bytes:
        """Return the 32-byte RFC 9162 Merkle root at ``tree_size`` (default: current)."""
        n = len(self._leaf_hashes) if tree_size is None else tree_size
        if not _is_strict_int(n) or n < 0 or n > len(self._leaf_hashes):
            raise MerkleProofError(
                code="INVALID_TREE_SIZE",
                message="Requested tree_size is out of bounds.",
            )
        return self._mth(0, n)

    def root_b64(self, tree_size: int | None = None) -> str:
        """Return standard base64 encoding of the 32-byte Merkle root."""
        return base64.b64encode(self.root(tree_size)).decode("ascii")

    def _path(self, m: int, start: int, end: int) -> list[bytes]:
        """Exact RFC 9162 §2.1.3.1 ``PATH(m, D[start:end])``."""
        n = end - start
        if n == 1:
            return []
        k = largest_power_of_2_less_than(n)
        if m < k:
            return [*self._path(m, start, start + k), self._mth(start + k, end)]
        return [*self._path(m - k, start + k, end), self._mth(start, start + k)]

    def inclusion_proof(self, leaf_index: int, tree_size: int | None = None) -> list[bytes]:
        """Generate RFC 9162 inclusion audit path for ``leaf_index`` in ``tree_size``."""
        n = len(self._leaf_hashes) if tree_size is None else tree_size
        if not _is_strict_int(n) or n <= 0 or n > len(self._leaf_hashes):
            raise MerkleProofError(
                code="INVALID_TREE_SIZE",
                message="tree_size must be within [1, current_size].",
            )
        if not _is_strict_int(leaf_index) or leaf_index < 0 or leaf_index >= n:
            raise MerkleProofError(
                code="INVALID_LEAF_INDEX",
                message="leaf_index must be within [0, tree_size).",
            )
        return self._path(leaf_index, 0, n)

    def _subproof(self, m: int, start: int, end: int, is_complete_subtree: bool) -> list[bytes]:
        """Exact RFC 9162 §2.1.4.1 ``SUBPROOF(m, D[start:end], b)``."""
        n = end - start
        if m == n:
            return [] if is_complete_subtree else [self._mth(start, end)]
        k = largest_power_of_2_less_than(n)
        if m <= k:
            return [
                *self._subproof(m, start, start + k, is_complete_subtree),
                self._mth(start + k, end),
            ]
        return [*self._subproof(m - k, start + k, end, False), self._mth(start, start + k)]

    def consistency_proof(self, first_size: int, second_size: int | None = None) -> list[bytes]:
        """Generate RFC 9162 consistency proof from ``first_size`` to ``second_size``."""
        n = len(self._leaf_hashes) if second_size is None else second_size
        if not _is_strict_int(n) or n < 0 or n > len(self._leaf_hashes):
            raise MerkleProofError(
                code="INVALID_TREE_SIZE",
                message="second_size is out of bounds.",
            )
        if not _is_strict_int(first_size) or first_size < 0 or first_size > n:
            raise MerkleProofError(
                code="INVALID_FIRST_SIZE",
                message="first_size must satisfy 0 <= first_size <= second_size.",
            )
        if first_size == 0 or first_size == n:
            return []
        return self._subproof(first_size, 0, n, True)


def verify_inclusion_proof(
    leaf_bytes: bytes,
    leaf_index: int,
    tree_size: int,
    audit_path: Sequence[bytes],
    expected_root: bytes,
) -> bool:
    """Verify an RFC 9162 §2.1.3.2 inclusion proof (returns ``False`` on any mismatch)."""
    if not isinstance(leaf_bytes, bytes):
        return False
    if not _is_strict_int(leaf_index) or not _is_strict_int(tree_size):
        return False
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    if not isinstance(expected_root, bytes) or len(expected_root) != HASH_LEN:
        return False
    max_len = 0 if tree_size == 1 else math.ceil(math.log2(tree_size))
    if len(audit_path) > max_len:
        return False
    for element in audit_path:
        if not isinstance(element, bytes) or len(element) != HASH_LEN:
            return False

    fn = leaf_index
    sn = tree_size - 1
    acc = leaf_hash(leaf_bytes)

    for sibling in audit_path:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            acc = node_hash(sibling, acc)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            acc = node_hash(acc, sibling)
        fn >>= 1
        sn >>= 1

    return sn == 0 and hmac.compare_digest(acc, expected_root)


def verify_consistency_proof(
    first_size: int,
    second_size: int,
    first_root: bytes,
    second_root: bytes,
    consistency_path: Sequence[bytes],
) -> bool:
    """Verify an RFC 9162 §2.1.4.2 dual-root consistency proof (``fr`` and ``sr``).

    Rejects:
    - negative sizes, booleans-as-ints, or ``second_size < first_size``
    - non-empty path when ``first_size == 0`` or ``first_size == second_size``
    - mismatched ``EMPTY_ROOT`` when ``first_size == 0`` (or ``second_size == 0``)
    - mismatched roots when ``first_size == second_size``
    - oversized paths (``len > 2 * ceil(log2(second_size))``) or empty path when ``0 < m < n``
    - wrong digest lengths, truncated paths, trailing extra elements, or bit flips
    """
    if not _is_strict_int(first_size) or not _is_strict_int(second_size):
        return False
    if first_size < 0 or second_size < first_size:
        return False
    if not isinstance(first_root, bytes) or len(first_root) != HASH_LEN:
        return False
    if not isinstance(second_root, bytes) or len(second_root) != HASH_LEN:
        return False
    for element in consistency_path:
        if not isinstance(element, bytes) or len(element) != HASH_LEN:
            return False

    if first_size == 0:
        if len(consistency_path) != 0:
            return False
        if not hmac.compare_digest(first_root, EMPTY_ROOT):
            return False
        return second_size != 0 or hmac.compare_digest(second_root, EMPTY_ROOT)

    if first_size == second_size:
        return len(consistency_path) == 0 and hmac.compare_digest(first_root, second_root)

    # Now guaranteed: 0 < first_size < second_size (so second_size >= 2)
    max_len = 2 * math.ceil(math.log2(second_size))
    if len(consistency_path) == 0 or len(consistency_path) > max_len:
        return False

    path = list(consistency_path)
    if _is_power_of_2(first_size):
        path = [first_root, *path]

    fn = first_size - 1
    sn = second_size - 1

    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    fr = path[0]
    sr = path[0]

    for elem in path[1:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = node_hash(elem, fr)
            sr = node_hash(elem, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, elem)
        fn >>= 1
        sn >>= 1

    return (
        sn == 0
        and hmac.compare_digest(fr, first_root)
        and hmac.compare_digest(sr, second_root)
    )
