"""Merkle tree hashing, inclusion and consistency proofs (RFC 6962 / RFC 9162).

leaf  = SHA-256(0x00 || entry bytes)
node  = SHA-256(0x01 || left || right)
Trees split at the largest power of two smaller than the size, exactly as
Certificate Transparency logs do, so standard CT tooling can check proofs.
All functions take and return raw 32-byte hashes.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterator

EMPTY_ROOT = hashlib.sha256(b"").digest()

# Hash of the perfect subtree of `size` leaves (a power of two) starting at leaf `start`.
Subtree = Callable[[int, int], bytes]


def leaf_hash(entry: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + entry).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def root(leaves: list[bytes]) -> bytes:
    """Merkle tree hash of a list of leaf hashes."""
    n = len(leaves)
    if n == 0:
        return EMPTY_ROOT
    if n == 1:
        return leaves[0]
    k = _split(n)
    return node_hash(root(leaves[:k]), root(leaves[k:]))


def inclusion_proof(index: int, leaves: list[bytes]) -> list[bytes]:
    """Audit path for leaf `index` (0-based) in the tree of `leaves`."""
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError("leaf index out of range")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return [*inclusion_proof(index, leaves[:k]), root(leaves[k:])]
    return [*inclusion_proof(index - k, leaves[k:]), root(leaves[:k])]


def verify_inclusion(index: int, size: int, leaf: bytes, proof: list[bytes], expected_root: bytes) -> bool:
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == expected_root


def _subproof(m: int, leaves: list[bytes], complete: bool) -> list[bytes]:
    n = len(leaves)
    if m == n:
        return [] if complete else [root(leaves)]
    k = _split(n)
    if m <= k:
        return [*_subproof(m, leaves[:k], complete), root(leaves[k:])]
    return [*_subproof(m - k, leaves[k:], False), root(leaves[:k])]


def consistency_proof(old_size: int, leaves: list[bytes]) -> list[bytes]:
    """Proof that the first `old_size` leaves are a prefix of `leaves` (append-only)."""
    n = len(leaves)
    if not 0 < old_size <= n:
        raise ValueError("old_size must be between 1 and the tree size")
    if old_size == n:
        return []
    return _subproof(old_size, leaves, True)


def verify_consistency(
    old_size: int, new_size: int, old_root: bytes, new_root: bytes, proof: list[bytes]
) -> bool:
    if old_size == new_size:
        return not proof and old_root == new_root
    if not 0 < old_size < new_size or not proof:
        return False
    if old_size & (old_size - 1) == 0:
        proof = [old_root, *proof]
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == old_root and sr == new_root and sn == 0


# ---------------------------------------------------------------- trees from stored subtrees
# The same trees and proofs as above, computed from hashes of perfect subtrees instead of every
# leaf. A tree of n leaves needs O(log n) subtree hashes for its root and O(log² n) for a proof.
# Every perfect subtree the RFC 6962 split visits is aligned: it starts at a multiple of its size.


def _mth(get: Subtree, start: int, n: int) -> bytes:
    if n == 0:
        return EMPTY_ROOT
    if n & (n - 1) == 0:
        return get(start, n)
    k = _split(n)
    return node_hash(_mth(get, start, k), _mth(get, start + k, n - k))


def root_from(get: Subtree, size: int) -> bytes:
    return _mth(get, 0, size)


def _path(get: Subtree, index: int, start: int, n: int) -> list[bytes]:
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return [*_path(get, index, start, k), _mth(get, start + k, n - k)]
    return [*_path(get, index - k, start + k, n - k), _mth(get, start, k)]


def inclusion_proof_from(get: Subtree, index: int, size: int) -> list[bytes]:
    if not 0 <= index < size:
        raise IndexError("leaf index out of range")
    return _path(get, index, 0, size)


def _subproof_from(get: Subtree, m: int, start: int, n: int, complete: bool) -> list[bytes]:
    if m == n:
        return [] if complete else [_mth(get, start, n)]
    k = _split(n)
    if m <= k:
        return [*_subproof_from(get, m, start, k, complete), _mth(get, start + k, n - k)]
    return [*_subproof_from(get, m - k, start + k, n - k, False), _mth(get, start, k)]


def consistency_proof_from(get: Subtree, old_size: int, size: int) -> list[bytes]:
    if not 0 < old_size <= size:
        raise ValueError("old_size must be between 1 and the tree size")
    if old_size == size:
        return []
    return _subproof_from(get, old_size, 0, size, True)


def frontier(size: int) -> list[tuple[int, int]]:
    """The perfect subtrees covering leaves [0, size), left to right, as (level, index):
    level L, index j covers leaves [j * 2^L, (j + 1) * 2^L)."""
    out, start = [], 0
    for level in reversed(range(size.bit_length())):
        if size >> level & 1:
            out.append((level, start >> level))
            start += 1 << level
    return out


def extend(front: list[tuple[int, int, bytes]], leaf: bytes) -> list[tuple[int, int, bytes]]:
    """Add the next leaf to a frontier of (level, index, hash). Changes `front` in place and returns
    the perfect subtrees of level 1 and up that the leaf completed."""
    index = (front[-1][1] + 1) << front[-1][0] if front else 0
    front.append((0, index, leaf))
    made = []
    while len(front) >= 2 and front[-1][0] == front[-2][0]:
        (level, left_index, left), (_, _, right) = front[-2], front[-1]
        node = (level + 1, left_index >> 1, node_hash(left, right))
        front[-2:] = [node]
        made.append(node)
    return made


def perfect_nodes(leaves: list[bytes]) -> Iterator[tuple[int, int, bytes]]:
    """Every perfect subtree of level 1 and up in the tree of `leaves`, as (level, index, hash)."""
    front: list[tuple[int, int, bytes]] = []
    for leaf in leaves:
        yield from extend(front, leaf)
