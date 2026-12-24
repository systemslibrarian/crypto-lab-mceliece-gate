# crypto-lab-mceliece-gate

`Classic McEliece` · `Binary Goppa` · `AES-256-GCM` · `Code-Based`

## What It Is

Robert McEliece proposed a code-based **public-key encryption** scheme in 1978. [Classic McEliece](https://classic.mceliece.org/index.html) is a later post-quantum **key encapsulation mechanism (KEM)** built from that line of work and submitted to NIST in 2017. [NIST IR 8545 (March 2025)](https://csrc.nist.gov/pubs/ir/8545/final) records NIST’s selection of HQC for further standardization. ISO/IEC standardized selected Classic McEliece parameter sets in June 2026 in [ISO/IEC 18033-2:2006/Amd 2:2026](https://www.iso.org/standard/86890.html). The [Classic McEliece team lists the covered variants](https://classic.mceliece.org/iso.html) in the 460896, 6688128, 6960119 and 8192128 families. The KEM uses binary Goppa codes over GF(2^m). Its security depends both on hard generic decoding and on the hidden Goppa structure resisting structural attacks; worst-case NP-hardness for random codes does not establish the security of these specific public keys. The smallest submitted parameter set (mceliece348864), which the June 2026 ISO amendment excludes, carries a 261,120-byte public key, roughly 220× that of ML-KEM-768.

The lab also has a [Challenge](#challenge-find-the-error-vector-in-python). Students write a Python program that finds the two flipped bits of a toy ciphertext by information-set decoding, without the trapdoor, and count how many tries it needs.

**TII challenge results (November 24, 2026).** In their revised preprint, Chai and Fan report recovering private keys for three more public TII Track-2 challenges (TII-237, TII-235 and TII-185). The authors limit that result to challenge sizes. Practical key recovery at Classic McEliece parameters remains undemonstrated, and Weis’s full-size costs below are heuristic estimates. The browser runs only its toy GF(16) Goppa demonstration. [Chai and Fan, ePrint 2026/2993](https://opencryptology.org/2026/2993)

**Research update (October 6, 2026, version 0.5):** [Weis, ePrint 2026/1984](https://eprint.iacr.org/2026/1984), a preprint building on [Ghoshal, Ishai, Jain and Sun, ePrint 2026/1630](https://eprint.iacr.org/2026/1630) (GIJS), estimates each sparse linear-algebra run across five Classic McEliece candidate parameter sets at 2^89–2^98 bit operations without memory charges, 2^107–2^117 with square-root charges for the memory addressed by each operation, or 2^117–2^128 with the Classic McEliece security guide's whole-memory accounting. These are **per-run costs**: one recovery method needs 100–1,400 runs; another, building on GIJS key recovery, needs one. The production-scale estimates rest on four explicit heuristic assumptions tested on small keys. The recoveries Weis demonstrated are **toy-sized**; no production-sized key was recovered, and the estimated work remains impractical. This result is independent of the quantum-decoding discussion and does not change NIST's 2025 standardization decision.

**Distinguishing evidence (CRYPTO 2026):** [Hemmert and Wiemers](https://doi.org/10.1007/978-3-032-35398-6_7) distinguish certain alternant and Goppa codes from general linear codes. Their experiments use smaller parameters, and their Classic McEliece analysis estimates distinguishing costs. A distinguisher alone supplies neither a decoder nor a recovered key.

For a given parameter set, the nonzero-operation count with free memory and the estimate that charges for all memory differ by about 28–30 in the base-2 exponent. Both describe the same estimated computation. For mceliece348864, the estimated gap below its targeted NIST level is comparable to the spread between models. For the four larger submitted sets, every model leaves the estimate far below the targeted level. Both conclusions depend on the full-size assumptions. [Fernandez, pp. 15–18](https://arxiv.org/abs/2610.31196).

**Deployment guidance (October 1, 2026):** [BSI](https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/Classic-McEliece_261001.html) advises against using Classic McEliece in new developments or when planning new cryptographic applications. BSI states that its recommended parameter sets are not currently subject to a practical attack. This is deployment guidance following structural cryptanalysis, not an ISO withdrawal or a change to NIST’s 2025 decision. Earlier TR-02102-1 recommendations were limited to hybrid use.

## When to Use It

- **Studying long-horizon archival encryption:** explore code-based diversity and its costs; BSI currently advises against selecting Classic McEliece for new applications.
- **Studying high-assurance government or defense designs:** examine historical McEliece use cases alongside the October 2026 BSI restriction on new applications.
- **Store-now / decrypt-later threat models:** study classical structural research as well as quantum attacks; this educational example is not a recommendation to deploy McEliece.
- **Hybrid design education:** Classic McEliece and ML-KEM are both post-quantum components with different assumptions. A post-quantum/traditional hybrid also needs a traditional component, for example elliptic-curve Diffie–Hellman. Both designs require a combiner. See [RFC 9794 §3](https://www.rfc-editor.org/rfc/rfc9794.html#section-3). BSI advises against new applications of Classic McEliece.
- **Not for bandwidth-constrained TLS or IoT:** a 261 KB public key is prohibitive in handshake protocols or constrained devices — use ML-KEM (FIPS 203) instead.
- **Do NOT treat this as production McEliece:** it is a teaching demo running a toy GF(2⁴) Goppa code, not constant-time, and not the full submitted KEM API.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-mceliece-gate](https://systemslibrarian.github.io/crypto-lab-mceliece-gate/)**

A **30-second primer** opens the page, defining the four load-bearing terms in newcomer language — error-correcting code, syndrome, trapdoor, and why decoding a random code is hard — and introducing GF(16)/nibble notation before the first hex appears. The demo then runs a **real binary Goppa code over GF(2⁴)** in the browser — not a hash-based stand-in. Panel 1 also lets you **toggle between the structured generator `G` Bob holds and the scrambled public generator `G_pub = S·G·P`** an attacker sees — both computed live — to compare the matrices. The toy generator has its identity block on the right, in its information positions. The Goppa support and polynomial are the trapdoor. Classic McEliece serializes the non-identity block of a systematic parity-check matrix. Row mixing leaves the code unchanged. The column permutation creates an equivalent code with the same distances and relabeled positions. A key-family distinguisher alone supplies no decoder or key recovery. See [Fernandez, pp. 4–8 and 17–18](https://arxiv.org/abs/2610.31196). The syndrome depends only on the error pattern. A zero syndrome establishes that the received vector is a codeword, which can be a different codeword after enough errors. You can watch a message get encoded, have a weight-`t` error injected (highlighted bit-by-bit), and then see **real Patterson decoding** locate and correct the errors via the live syndrome polynomial `S(z)`, its inverse, the square root, and the error locator `σ(z)` — each step now carries a click-to-expand **"why this step"** annotation explaining what the transform buys you. The “Exceed correction radius” control adds enough errors to leave the guaranteed correction range. The decoder may fail or return a different codeword, and the lab checks whether the two derived secrets match. The toy derives its secret from both the message and the error pattern, so recovering the original codeword after clearing errors can still give a different secret. Panel 3 contrasts trapdoor decoding with exhaustive enumeration in the toy. It separates the number of fixed-weight patterns at the submitted parameters from generic and structural cost estimates. The browser provides no full-size decoder benchmark. Alice derives an AES-256-GCM key from her encapsulated secret and encrypts. Bob derives his key from his recovered secret and authenticates and decrypts the message. The wrap displays the encrypted UTF-8 payload, the appended 16-byte tag, and the separate 12-byte IV. The size panel shows the submitted 261,120-byte mceliece348864 public-key size and displays only the first 8,192 bytes of a simulated hex preview. The comparison panel shows size tradeoffs for Classic McEliece, ML-KEM-512, BIKE-L1 and HQC-128. It labels the 1978 McEliece proposal and the 2017 submissions as historical milestones. Assessing security requires current evidence about the specific parameter set.

The comparison uses **2,241 bytes** for the HQC-128/HQC-1 public key and **4,433 bytes** for its ciphertext, from the [HQC team's 12 October 2026 specification, Table 9](https://pqc-hqc.org/doc/hqc_specifications_2026_10_12.pdf). The cycle counts remain archived Round 3 reference benchmarks; they are labeled separately from these current sizes and are not benchmarks of the revised HQC specification. HQC is selected for NIST standardization, while BIKE and Classic McEliece were not selected in NIST's 2025 Round 4 decision.

Panel 3 hashes one message byte followed by two error-vector bytes, packed least-significant bit first within each byte. The hex result previews the first eight digest bytes. The 8-bit message and exact-weight-two error vector have only 30,720 possible pairs. This classroom bound applies even when the wrap uses AES-256-GCM.

The Patterson trace is one decoder design. [Fallnich et al., §§2.2.1–2.3](https://doi.org/10.46586/tches.v2024.i2.403-425) use inversionless Berlekamp–Massey for a constant-time hardware decoding core for mceliece6960119. Full decapsulation also requires plaintext checks and SHAKE256.

After the five panels comes the [Challenge](https://systemslibrarian.github.io/crypto-lab-mceliece-gate/#challenge), where students write their own attack on the toy code in Python and measure it.

See **[LIMITATIONS.md](LIMITATIONS.md)** for a precise breakdown of what is cryptographically real versus simulated.

## Challenge: Find the Error Vector in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-mceliece-gate/#challenge) lets
students write and run Python in the page. It has one exercise, at advanced level: decode a toy
ciphertext by information-set decoding, with the public key alone.

| Call | What the program receives | Limit per game |
| --- | --- | --- |
| `oracle.info()` | the scrambled public key `G_pub` (8 rows of 16 bits), the ciphertext (16 bits) and the error weight 2 | 8 calls, free |
| `oracle.shuffle()` | the 16 positions in a new random order; one call is one try | 64 calls |

The information set of a shuffle is the first eight positions, read from left to right, whose
columns in the public key are independent. Each shuffle has exactly one vector of 16 bits that has only
zeros on the information set and that gives a codeword when its ones are flipped in the ciphertext.
If the information set has no error, this is the error vector. The program returns a list with
the vector of every shuffle. The last one is its answer.

Every game makes a new scramble of the toy code, a new message and a new error vector. A game is won
only when all of these are true:

1. There is one vector for each shuffle, and at least one shuffle.
2. For each vector, flipping its ones in the ciphertext gives a codeword.
3. Each vector has only zeros on the information set of its shuffle.
4. The last vector has exactly 2 ones.

The program returns every vector because the toy code is so small. It has only 120 error patterns of
weight 2 and 256 messages, so a full search is quick too and finds the error vector. Such a program
could then shuffle until an information set misses both errors. But it does not know the vectors of the
tries before that one, so it wins only when the first shuffle is already good.

| Program | Predicted wins |
| --- | --- |
| Starter | 0% |
| Full search without a shuffle, or decoding with orders that the program makes itself | 0% |
| One try without the weight check | 7/30, about 23% |
| Full search, then shuffles until an information set misses both errors | 7/30, about 23% |
| Worked solution | 100%, with about 30/7 = 4.3 tries per game |

One try works when both errors are among the eight positions left out: 28 of the 120 patterns.
A wrong try is easy to recognize. The code has minimum distance 5, so it gives a vector with at
least 3 ones. For mceliece348864 (3,488 positions, dimension 2,720, 64 errors) the same count gives
about 2^143 tries for this simplest form of the method. Better forms need fewer. Real parameters are
far outside this exercise, and its result says nothing about them.

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An
exception, a wrong return type or a timeout stops the run as an error and is never counted as a win.
The code, the scramble, the encryption and the parity check are the ones that the panels use, in
`src/toy/`. The rules of the game are in `src/challenge/error-recovery.ts`. Python runs in the
browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `mceliece-gate-python-kit.zip`, which plays the same game on your
own computer. It needs Python 3.10 or newer and nothing else. Run only your own or trusted Python
files. The native kit executes them with your local account’s permissions. Its source is in
[`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- **Key reuse across encapsulations:** the KEM permits reuse of a public key, but many sessions under one key can lower the generic multi-instance decoding work factor (see [Syndrome Drain](https://systemslibrarian.github.io/crypto-lab-syndrome-drain/)). Each encapsulation must sample fresh randomness; reusing an error vector can undermine the KEM's security. Rotation limits the multi-instance effect but does not address structural key recovery.
- **Public key substitution (no binding to identity):** Classic McEliece KEMs do not authenticate the public key — an attacker who can substitute their own key performs a classic MitM. Key infrastructure (certificates, pre-shared fingerprints) must bind the public key to an identity.
- **Parameter set downgrade:** mceliece348864 was submitted at NIST Level 1 using the then-known attack estimates. Protocol negotiation that allows fallback to smaller (non-submitted) parameters further undermines security; the 2026 structural estimates also require separate consideration for the submitted sets.
- **Teaching model:** the interactive code runs a binary Goppa code with Patterson decoding at GF(2⁴) parameters (n=16, k=8, t=2). It exposes variable-time steps, has its own toy key derivation, and omits implicit rejection. Panel 2 labels the specified public-key size and shows a simulated excerpt. See [LIMITATIONS.md](LIMITATIONS.md).
- **Memory exposure of the private key:** 261,120 bytes (255 KiB or 261.12 kB) is the size of the mceliece348864 *public* key; its private key is 6,492 bytes ([Classic McEliece guide for implementors, 23 October 2022, Table 1](https://classic.mceliece.org/mceliece-impl-20221023.pdf)). The private key is small but long-lived; insecure memory handling (logging, serialization to localStorage, XHR transmission) exposes the trapdoor on any system that touches it.

### Teaching format and implementation scope

Panel 1 shows a 1978-style scrambled generator matrix. Panel 3 uses the toy
unscrambled generator and sends a noisy codeword. The submitted Classic
McEliece specification uses a systematic parity-check public-key block and
syndrome-based encapsulation, with specified key derivation and implicit
rejection ([§§4.2 and 5](https://classic.mceliece.org/mceliece-spec-20221023.pdf)).

The browser's Patterson decoder is variable-time. Published engineering
studies examine other decoder designs ([Fallnich et al., 2024](https://doi.org/10.46586/tches.v2024.i2.403-425)).
[Alexei, Choudary and Drăgoi](https://opencryptology.org/2025/2043) report power
leakage in specific unprotected Berlekamp–Massey implementations. Timing behavior
and physical leakage each require evaluation on the implementation and platform
being deployed.

## Real-World Usage

- **NIST Round 4 outcome ([NIST IR 8545, March 2025](https://csrc.nist.gov/pubs/ir/8545/final)):** NIST selected HQC for standardization and cited public-key size and limited adoption interest in its decision on Classic McEliece. At the time, ISO work was ongoing. The [Classic McEliece project’s ISO history](https://classic.mceliece.org/iso.html) records publication of the ISO/IEC standard in June 2026.
- **PQCRYPTO EU project (September 2015):** its [initial recommendations, §4](https://pqcrypto.eu.org/docs/initial-recommendations.pdf#page=8) list McBits’ binary-Goppa McEliece parameters (n = 6,960, k = 5,413, t = 119) under public-key encryption. The later Classic McEliece KEM submission to NIST dates to 2017.
- **Open Quantum Safe (liboqs):** the [liboqs README](https://github.com/open-quantum-safe/liboqs/blob/main/README.md) lists Classic McEliece among its KEMs (implementation sourced from PQClean), describes the library as meant for research and prototyping with prototype TLS integration through the OQS OpenSSL 3 provider, and states that it does not recommend relying on the library in production.
- **German BSI guidance:** earlier TR-02102-1 recommendations covered hybrid use; the [October 1, 2026 notice](https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/Classic-McEliece_261001.html) now advises against new McEliece developments and planned applications. This does not establish a practical attack on its recommended parameter sets.

**Standards reviewed 15 November 2026:** key sizes follow the [Classic McEliece guide for implementors (23 October 2022), Table 1](https://classic.mceliece.org/mceliece-impl-20221023.pdf) — mceliece348864 public key 261,120 bytes, private key 6,492 bytes; an earlier revision called the private key "261 KB". A bullet crediting PQShield with a Classic McEliece hardware IP was removed because no primary (vendor) source for it was found, and the liboqs bullet now states only what that project's README says about itself.

Also on 15 November 2026, three page corrections: the cryptanalysis timeline dated the Sidelnikov-Shestakov attack to 1988, but the paper is [Sidelnikov & Shestakov, "On insecurity of cryptosystems based on generalized Reed-Solomon codes", *Discrete Mathematics and Applications* 2(4), 1992](https://doi.org/10.1515/dma.1992.2.4.439); the S·G·P scramble captions called the identity block of the systematic generator matrix "the systematic structure Bob's trapdoor relies on", but systematic form is public — Classic McEliece's public key is the T of H = (I | T) ([specification of 23 October 2022](https://classic.mceliece.org/mceliece-spec-20221023.pdf), §4.2) — and the trapdoor is the Goppa support L and polynomial g; and Panel 5 still carried the government/defense usage claim this file dropped above.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-mceliece-gate
cd crypto-lab-mceliece-gate
npm install
npm run dev
```

## Testing & Accessibility

```bash
npm test         # Python kit tests, then Vitest: GF(16) laws, exhaustive Patterson decode, KEM round-trip, DOM + XSS, Challenge
npm run build    # tsc --noEmit && vite build
npm run test:a11y                 # all browser tests, with real Python in the page
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule

# Accessibility + responsive audit (requires: npx playwright install chromium)
npm run preview  # in one terminal
npm run a11y     # in another: axe-core WCAG 2.1 AA scan at 320px + desktop, screenshots to .a11y/
```

The `a11y` audit passes with **0 serious/critical WCAG 2.1 AA violations** and **0 horizontal overflow** at a 320px viewport.

The test suite exhaustively verifies that the toy Goppa code corrects **every** error pattern of weight ≤ t at every position, cross-checked against a brute-force syndrome oracle; that the public-key scramble `G_pub = S·G·P` uses a genuinely invertible `S` and a real permutation `P` and that every scrambled row is still a codeword; plus a jsdom integration test that drives the full encapsulate → decapsulate flow and the new primer / scramble-toggle / Patterson-annotation UI. CI runs typecheck + tests before every deploy.

- **49 unit tests**, 13 of them for the Challenge.
- **16 tests for the Python kit**, which has its own separate Python version of the code and the game.
- **40 browser tests**, 14 of them for the Challenge. The accessibility gate also scans the panel
  after a finished run and after an error.
- **56 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one changes
  the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/information-set.json` holds encryptions, information sets and answers that the page
and the kit must both judge in the same way. They were computed with the Python package `galois`, not
with this lab's code.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original McEliece construction.** R. J. McEliece. A Public-Key Cryptosystem Based On Algebraic Coding Theory. DSN Progress Report 42-44, Jet Propulsion Laboratory, January–February 1978, pp. 114–116. [Official publication](https://ipnpr.jpl.nasa.gov/progress_report/42-44/44N.PDF). The original code-based public-key encryption construction, separately identified from later Classic McEliece specifications.
- **NP-completeness of general decoding.** Elwyn R. Berlekamp, Robert J. McEliece, Henk C. A. van Tilborg. On the Inherent Intractability of Certain Coding Problems. IEEE Transactions on Information Theory 24(3), pp. 384–386, 1978. [doi:10.1109/tit.1978.1055873](https://doi.org/10.1109/tit.1978.1055873). Shows that the general decoding problem for linear codes is NP-complete, which suggests but does not prove that no polynomial-time decoder exists; this worst-case result stands behind the primer’s “Why a random code is hard to decode”, and it does not by itself make a particular Goppa public key hard to decode.
- **Information-set attack on McEliece.** Pil Joong Lee, Ernest F. Brickell. An Observation on the Security of McEliece’s Public-Key Cryptosystem. Advances in Cryptology — EUROCRYPT ’88, Lecture Notes in Computer Science, pp. 275–280, 1988. [doi:10.1007/3-540-45961-8_25](https://doi.org/10.1007/3-540-45961-8_25). An early information-set decoding attack on McEliece’s cryptosystem, from the same family of attacks as the one the Challenge runs at toy size.
- **Improved information-set decoding against McEliece.** Daniel J. Bernstein, Tanja Lange, Christiane Peters. Attacking and Defending the McEliece Cryptosystem. Post-Quantum Cryptography (PQCrypto 2008), Lecture Notes in Computer Science, pp. 31–46, 2008. [doi:10.1007/978-3-540-88403-3_3](https://doi.org/10.1007/978-3-540-88403-3_3). Improves Stern’s information-set decoding attack, reports that McEliece’s originally proposed parameters can be broken with it, and proposes new parameters against all known attacks; it is the 2008 entry of the Panel 5 timeline and the kind of generic attack that Panel 3 separates from exhaustive enumeration.
- **Distinguisher for Goppa codes.** Tobias Hemmert, Andreas Wiemers. Distinguishing Goppa Codes Using Higher-Order Vanishing. Advances in Cryptology — CRYPTO 2026, Lecture Notes in Computer Science, pp. 191–223, 2026. [doi:10.1007/978-3-032-35398-6_7](https://doi.org/10.1007/978-3-032-35398-6_7). Tells certain alternant and Goppa codes apart from general linear codes using higher-order vanishing, the August 2026 entry of the Panel 5 timeline; as Panel 1 explains, a distinguisher alone recovers no private key.
- **Power side-channel key recovery.** Andrei Alexei, Marios Omar Choudary, Vlad-Florin Drăgoi. Key-Recovery Side-Channel Attack on the Berlekamp-Massey Decoding Algorithm in the Classic McEliece KEM. IACR Transactions on Cryptographic Hardware and Embedded Systems 2026(4), pp. 838–862, 2026. [doi:10.46586/tches.v2026.i4.838-862](https://doi.org/10.46586/tches.v2026.i4.838-862). Recovers the secret Goppa support, and then the Goppa polynomial, of the first Classic McEliece parameter set from the power consumption of unprotected Berlekamp–Massey decoding, using chosen ciphertexts and a template attack on an ARM Cortex-M4; this is the published version of the leakage work cited in Panel 3’s implementation note, and a reason the lab’s visible, variable-time decoder is for teaching only.
- **SHAKE component.** National Institute of Standards and Technology (US). SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions. FIPS 202, 2015. [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202). The extendable-output-function specification for the local component.
- **AES component.** National Institute of Standards and Technology (US). Advanced Encryption Standard (AES). FIPS 197, updated 2023. [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). The defining AES construction specification.
- **GCM component.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). The authenticated-encryption mode specification for the local AES-GCM component.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`, and Related demos below comes from `src/related.json`. Run `npm run reading:write` in the application directory after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [BIKE Vault](https://systemslibrarian.github.io/crypto-lab-bike-vault/)
- [HQC Vault](https://systemslibrarian.github.io/crypto-lab-hqc-vault/)
- [Kyber Vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/)
- [Syndrome Drain](https://systemslibrarian.github.io/crypto-lab-syndrome-drain/)
- [PQ Families](https://systemslibrarian.github.io/crypto-lab-pq-families/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
