from hashlib import sha256
import os


def H(data: bytes) -> bytes:
    return sha256(data).digest()


# --- Hash Commitment ---

def hash_commit(m: bytes, r: bytes | None = None) -> tuple[bytes, bytes]:
    if r is None:
        r = os.urandom(32)
    return H(m + r), r


def hash_verify(c: bytes, m: bytes, r: bytes) -> bool:
    return H(m + r) == c


# --- Binary Merkle Tree (with domain separation) ---

def hash_leaf(data: bytes) -> bytes:
    return H(b"\x00" + data)


def hash_node(left: bytes, right: bytes) -> bytes:
    return H(b"\x01" + left + right)


class MerkleTree:
    def __init__(self, items: list[bytes]):
        assert len(items) > 0 and (len(items) & (len(items) - 1)) == 0, "use a power-of-2 number of leaves"
        self.layers: list[list[bytes]] = [[hash_leaf(x) for x in items]]
        while len(self.layers[-1]) > 1:
            cur = self.layers[-1]
            nxt = [hash_node(cur[i], cur[i + 1]) for i in range(0, len(cur), 2)]
            self.layers.append(nxt)

    @property
    def root(self) -> bytes:
        return self.layers[-1][0]

    def prove(self, index: int) -> list[tuple[bytes, str]]:
        """Returns sibling hashes + side ('L' or 'R') along the path to the root."""
        proof = []
        idx = index
        for layer in self.layers[:-1]:
            if idx % 2 == 0:
                proof.append((layer[idx + 1], "R"))
            else:
                proof.append((layer[idx - 1], "L"))
            idx //= 2
        return proof

    @staticmethod
    def verify(item: bytes, proof: list[tuple[bytes, str]], root: bytes) -> bool:
        acc = hash_leaf(item)
        for sibling, side in proof:
            acc = hash_node(acc, sibling) if side == "R" else hash_node(sibling, acc)
        return acc == root


if __name__ == "__main__":
    # 1. Test hash commitment
    msg = b"vote: yes"
    c, r = hash_commit(msg)
    assert hash_verify(c, msg, r)
    assert not hash_verify(c, b"vote: no", r)
    print("Hash commitment verified:", c.hex()[:16] + "...")

    # 2. Test Merkle tree inclusion proof
    leaves = [f"M{i}".encode() for i in range(1, 9)]
    tree = MerkleTree(leaves)
    proof = tree.prove(0)  # prove M1
    assert len(proof) == 3  # log2(8) = 3 sibling hashes
    assert MerkleTree.verify(b"M1", proof, tree.root)
    assert not MerkleTree.verify(b"M9", proof, tree.root)
    print(f"Merkle root: {tree.root.hex()[:16]}... | proof length for 8 leaves: {len(proof)}")
