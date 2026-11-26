# Exercise 01 - Hash & Merkle Commitments

## Part A - Breaking Hiding Without Randomness
Suppose a server commits to a 4-digit PIN using `H(pin)` with no salt `r`. Write a short script to recover the PIN from the commitment in milliseconds, then fix it using `hash_commit(pin, r)`.

## Part B - Merkle Tree Second-Preimage Attack (Missing Domain Separation)
Take a Merkle tree that does **not** use the `0x00` / `0x01` domain separation prefixes (it hashes leaves and internal nodes with plain `sha256(a + b)`):
1. Build a tree over 4 leaves `[M1, M2, M3, M4]`.
2. Forge a valid inclusion proof for a fake leaf `M_fake = H(M1) || H(M2)` against the **same** root!
3. Verify why adding `b"\x00"` (leaf) and `b"\x01"` (internal node) completely blocks this attack.
