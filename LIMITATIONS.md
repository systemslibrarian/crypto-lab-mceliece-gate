# What's Real and What's Simulated

This project is a **teaching model**, built to make the mechanics of Classic
McEliece visible. It is explicit about which parts are cryptographically real
and which are illustrative, so it can be trusted by a technical audience.

## ✅ Real

- **Binary Goppa code over GF(2⁴).** `src/toy/` constructs a genuine binary
  Goppa code: real GF(16) field arithmetic (log/antilog tables), an irreducible
  Goppa polynomial `g(z)`, the parity-check matrix `H[j][i] = αᵢʲ / g(αᵢ)`
  expanded to binary, and a generator matrix computed as the null space of `H`.
- **Patterson decoding.** `pattersonDecode` is the real algorithm: syndrome
  polynomial `S(z) = Σ_{i: rᵢ=1} 1/(z − αᵢ) mod g` from the received bits `r`,
  inverse, square root in
  `GF(16)[z]/g(z)`, the extended-Euclidean split, and the error locator
  `σ(z) = α(z)² + z·β(z)²`. Within the correction radius the roots
  identify the flipped positions. Beyond it the roots describe candidate
  corrections, and decoding may fail or select another codeword. The codeword's
  syndrome is zero, so the received word and the unknown error pattern have the
  same syndrome.
- **The toy trapdoor gap.** The same ciphertext is decoded two ways: with `(L, g)`
  via Patterson and without it via brute-force syndrome decoding. This shows
  the toy generic-decoding contrast, not a proof that production masked Goppa
  keys are indistinguishable from random or immune to structural key recovery.
- **Public-key scrambling `G_pub = S·G·P`.** `scrambleGenerator` builds a real
  invertible binary `S` (a product of elementary row operations) and a real
  column permutation `P` from a fixed teaching seed, then computes `S·G·P` live. The matrices repeat on reload. Panel 1 lets you toggle
  between the structured `G` Bob holds and the scrambled `G_pub` an attacker
  sees, watching the systematic identity block dissolve. `S` is verified
  invertible and every `G_pub` row is verified to remain a codeword of the
  column-permuted code, so the demonstration is faithful, not cosmetic.
- **AES-256-GCM.** The KEM + DEM wrap uses the browser's WebCrypto
  `crypto.subtle` — real AES-256-GCM, real SHA-256, real `getRandomValues`.
  Alice and Bob derive their keys from their respective toy shared secrets.
  The Web Crypto encryption output includes the encrypted payload and its
  16-byte authentication tag. The lab shows the 12-byte IV separately.
- **Specified parameter sizes.** Every key/ciphertext size shown (e.g. the
  261,120-byte mceliece348864 public key) is the exact value from the Classic
  McEliece submission. NIST did not standardize Classic McEliece (NIST IR 8545).
  The June 2026 ISO amendment excludes the submitted mceliece348864 set.

## ⚠️ Simulated or simplified

- **Toy parameters.** The live code uses `n = 16, k = 8, t = 2` over GF(2⁴) so
  every matrix and polynomial fits on screen. Real Classic McEliece uses
  GF(2¹²)/GF(2¹³), `n` in the thousands, and `t = 64…128`. Both use binary
  Goppa codes. The submitted public key and KEM have their own formats and
  algorithms, and the toy parameters are small enough to inspect by hand.
- **Panel 2's simulated public-key preview.** The browser expands a seed to
  the submitted 261,120-byte size and displays the first 8,192 simulated bytes
  (8 KiB). The parameter size comes from the specification. The hex is a
  simulation for scale, separate from the toy code's public generator.
- **No constant-time guarantees.** The decoder branches on secret-dependent
  data and is not side-channel hardened. Timing regularity and physical
  leakage resistance need separate evaluation. [Fallnich et al., §§2.2.1–2.3](https://doi.org/10.46586/tches.v2024.i2.403-425)
  use inversionless Berlekamp–Massey in a constant-time hardware decoding
  core for mceliece6960119. Full decapsulation also requires plaintext checks
  and SHAKE256. The report by [Alexei,
  Choudary and Drăgoi](https://opencryptology.org/2025/2043) concerns specific
  unprotected Berlekamp–Massey implementations. Use a vetted implementation
  and evaluate its leakage on the target platform.
- **Not the submitted KEM API.** No `crypto_kem_keypair/enc/dec` byte-exact I/O,
  no semantic-security transform (implicit rejection / KDF) as specified in the
  Classic McEliece submission.
- **Scrambling is shown, but the live KEM decodes with the unscrambled code.**
  Panel 1 now computes and displays a real `G_pub = S·G·P` (see the "Real"
  list). The Panel 3 KEM still encapsulates against the structured generator so
  the Patterson trace stays legible. The [submitted Classic McEliece
  specification](https://classic.mceliece.org/mceliece-spec-20221023.pdf),
  §§4.2 and 5, defines a public parity-check block `T` and a syndrome-based KEM
  with specified key derivation and implicit rejection.
- **No structural attack is implemented.** The attacker button performs toy
  brute-force decoding only. [Weis, ePrint 2026/1984](https://eprint.iacr.org/2026/1984)
  estimates a different key-recovery path for production parameter sets, under
  stated heuristics and a memory-cost model. Its completed key recovery is on a
  toy instance; no practical production-parameter break is demonstrated.

## For production

Use a vetted implementation such as
[liboqs](https://github.com/open-quantum-safe/liboqs) or the reference code from
the [Classic McEliece submission](https://classic.mceliece.org/).
