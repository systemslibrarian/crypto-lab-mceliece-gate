import {
  AES_GCM_TAG_BYTES,
  CLASSIC_MCELIECE_PARAMS,
  deriveAesKey,
  decryptMessage,
  encryptMessage,
  generateKeypair,
  toHex,
  type McElieceParams
} from "./mceliece";
import { COMPARISON_ROWS, formatCycles } from "./compare";
import {
  KEM_PUBLIC_KEY_BENCHMARKS,
  MCELIECE_348864_PUBLIC_KEY_BYTES,
  MCELIECE_YEARS,
  SIZE_COMPARISONS,
  barWidthPercent,
  formatBytes,
  percentOfMax
} from "./keysize";
import {
  buildToyGoppaCode,
  bruteForceSyndromeDecode,
  syndromeSearchSpace,
  scrambleGenerator,
  type ToyGoppaCode,
  type ScrambledGenerator
} from "./toy/goppa-code";
import { encapsulate, decapsulate, type ToyEncapsulation } from "./toy/toy-kem";
import { toNibble } from "./toy/gf16";
import { polyEval, type Poly } from "./toy/poly";

/* ======================================================================
   Helpers
   ====================================================================== */

function esc(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function schemeTag(name: string): string {
  const lower = name.toLowerCase();
  if (lower.includes("mceliece")) return "mceliece";
  if (lower.includes("ml-kem") || lower.includes("mlkem")) return "mlkem";
  if (lower.includes("bike")) return "bike";
  if (lower.includes("hqc")) return "hqc";
  if (lower.includes("rsa")) return "rsa";
  return "default";
}

/** Render a polynomial over GF(16) as HTML, e.g. z<sup>2</sup> + z + a. */
function polyStr(p: Poly): string {
  const terms: string[] = [];
  for (let i = p.length - 1; i >= 0; i -= 1) {
    const c = p[i];
    if (c === 0) continue;
    if (i === 0) {
      terms.push(toNibble(c));
    } else {
      const z = i === 1 ? "z" : `z<sup>${i}</sup>`;
      terms.push(c === 1 ? z : `${toNibble(c)}${z}`);
    }
  }
  return terms.length ? terms.join(" + ") : "0";
}

/**
 * Bit vector as a row of cells. Exposed to assistive tech as a single
 * image with a concise summary rather than N announced digits.
 */
function renderBitVector(bits: number[], errors: Set<number> = new Set()): string {
  const cells = bits
    .map((b, i) => {
      const flipped = errors.has(i);
      const cls = `bit-cell${b ? " one" : ""}${flipped ? " flipped" : ""}`;
      return `<span class="${cls}" aria-hidden="true">${b}</span>`;
    })
    .join("");
  const errPositions = [...errors].sort((a, b) => a - b);
  const errSummary = errPositions.length ? `, errors at positions ${errPositions.join(", ")}` : "";
  const label = `${bits.length}-bit vector ${bits.join("")}${errSummary}`;
  return `<div class="bit-vector" role="img" aria-label="${label}">${cells}</div>`;
}

/**
 * Editable ciphertext: each bit is a real button so the learner can
 * inject or clear errors. aria-pressed marks bits that differ from the
 * clean codeword (i.e. current errors).
 */
function renderEditableCiphertext(channel: number[], codeword: number[]): string {
  const cells = channel
    .map((b, i) => {
      const isErr = b !== codeword[i];
      const cls = `bit-cell bit-btn${b ? " one" : ""}${isErr ? " flipped" : ""}`;
      return `<button type="button" class="${cls}" data-bit="${i}" aria-pressed="${isErr}" aria-label="ciphertext bit ${i}, value ${b}${isErr ? ", error — activate to clear" : " — activate to flip"}">${b}</button>`;
    })
    .join("");
  return `<div class="bit-vector editable" role="group" aria-label="Ciphertext — activate a bit to add or remove an error">${cells}</div>`;
}

/**
 * One line of the Patterson chain with a plain-language "why this step"
 * that expands on click. The math (the polynomial value) is always shown;
 * the explanation is progressive disclosure so it serves newcomer and
 * cryptographer alike without cluttering the trace.
 */
function renderPattersonStep(
  labelHtml: string,
  valueHtml: string,
  whyShort: string,
  whyLong: string
): string {
  return `
  <div class="pstep">
    <p class="pstep-line"><strong>${labelHtml}</strong> <span class="result-mono">${valueHtml}</span></p>
    <details class="pstep-why">
      <summary><span class="pstep-why-tag">why this step</span> ${whyShort}</summary>
      <p>${whyLong}</p>
    </details>
  </div>`;
}

/**
 * σ(z) evaluated over the whole support set.
 *
 * Only a correction back to the original codeword identifies the actual
 * flipped positions in this walkthrough.
 */
function renderSigmaTable(code: ToyGoppaCode, sigma: Poly, originalCodeword: boolean): string {
  const rows = code.support
    .map((a, i) => {
      const v = polyEval(sigma, a);
      const root = v === 0;
      const mark = root ? (originalCodeword ? "✓ error" : "candidate root") : "—";
      return `<tr class="${root ? "row-root" : ""}">
        <th scope="row">${i}</th>
        <td>${toNibble(a)}</td>
        <td>${toNibble(v)}</td>
        <td>${mark}</td>
      </tr>`;
    })
    .join("");
  const summary = originalCodeword
    ? "Show σ(z) evaluated over every support element α<sub>i</sub> — this is how the trapdoor locates errors"
    : "Show σ(z) evaluated over every support element α<sub>i</sub> — roots are candidate corrections";
  const caption = originalCodeword
    ? "σ(z) evaluated at each support element. Zero values mark the flipped positions."
    : "σ(z) evaluated at each support element. Zero values mark candidate corrections.";
  return `
  <details class="sigma-details">
    <summary>${summary}</summary>
    <div class="table-wrap" role="region" aria-label="Error locator evaluated over the support set" tabindex="0">
      <table class="sigma-table">
        <caption class="sr-only">${caption}</caption>
        <thead><tr><th scope="col">i</th><th scope="col">α<sub>i</sub></th><th scope="col">σ(α<sub>i</sub>)</th><th scope="col">root?</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  </details>`;
}

/** Format binary matrix rows for the text view. */
function renderBinMatrix(rows: number[][]): string {
  return rows.map((r) => r.join(" ")).join("\n");
}

function renderGFMatrix(rows: number[][]): string {
  return rows.map((r) => r.map(toNibble).join(" ")).join("\n");
}

function secretHex(secret: Uint8Array, bytes = 8): string {
  return `${toHex(secret.slice(0, bytes))}…`;
}

/* ======================================================================
   HTML builders
   ====================================================================== */

function renderHeader(): string {
  return `
  <header class="cl-hero">
    <div class="cl-hero-main">
      <h1 class="cl-hero-title">Classic McEliece</h1>
      <p class="cl-hero-sub">Code-based KEM · Binary Goppa codes</p>
      <p class="cl-hero-desc">Follow a classroom encapsulation and Patterson decoding over a small binary Goppa code, then compare the submitted Classic McEliece key sizes.</p>
    </div>
    <aside class="cl-hero-why" aria-label="Why it matters">
      <span class="cl-hero-why-label">WHY IT MATTERS</span>
      <p class="cl-hero-why-text">Classic McEliece has no practical break at production parameters, but a 2026 preprint estimates a structural key-recovery attack below earlier generic-decoding estimates. Its huge public key is not the only tradeoff; see the research-status note below.</p>
    </aside>
  </header>
  <aside class="challenge-callout" aria-label="Student challenge"><a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a></aside>`;
}

function renderChips(): string {
  // `aria-label` is PROHIBITED on an element with no role — a bare <div> maps to
  // `generic`, and the name is silently discarded. axe files that under
  // `incomplete`, never under `violations`, so a violations-only gate reported
  // green while the label did nothing. These chips are a list of peers, so
  // `role="list"` / `role="listitem"` both makes the label legal and gives the
  // reader a count.
  return `
  <div class="primitive-chips" role="list" aria-label="Cryptographic primitives used">
    <span class="chip" role="listitem">Classic McEliece</span>
    <span class="chip" role="listitem">Binary Goppa</span>
    <span class="chip" role="listitem">Patterson decoding</span>
    <span class="chip" role="listitem">AES-256-GCM</span>
    <span class="chip" role="listitem">Code-Based</span>
  </div>`;
}

function renderWhyMatters(): string {
  return `
  <section class="why-matters" aria-label="What is real in this demo">
    <div class="disclosure" role="note">
      <strong>What the browser computes:</strong> Panels&nbsp;1 and&nbsp;3 use a binary Goppa code over GF(2<sup>4</sup>) and Patterson decoding. The classroom encapsulation sends a noisy codeword and uses its own key derivation. The submitted Classic McEliece KEM sends a syndrome and specifies separate derivation and implicit rejection rules. Panel&nbsp;2 shows submitted parameter sizes with simulated bytes. See <a href="https://github.com/systemslibrarian/crypto-lab-mceliece-gate/blob/main/LIMITATIONS.md">LIMITATIONS.md</a>.
    </div>
  </section>`;
}

/**
 * A k×n binary matrix drawn as a grid of on/off cells so a learner can
 * SEE structure (or its loss). Row weights are shown so the eye can track
 * how row-mixing changes each row. Exposed to AT as one summarized image.
 */
function renderMatrixGrid(rows: number[][], label: string, rowsExpanded = false): string {
  const cells = rows
    .map(
      (r) =>
        `<div class="mgrid-row">${r
          .map((b) => `<span class="mgrid-cell${b ? " on" : ""}" aria-hidden="true"></span>`)
          .join("")}</div>`
    )
    .join("");
  return `<div class="mgrid" role="img" aria-label="${esc(label)}">${cells}</div>
  <details class="matrix-rows"${rowsExpanded ? " open" : ""}><summary>Read matrix rows as text</summary><pre>${renderBinMatrix(rows)}</pre></details>`;
}

function structuredGeneratorCaption(code: ToyGoppaCode, setBits: number): string {
  return `<strong>Structured G (${code.k}×${code.n}).</strong> The rightmost ${code.k} columns form an identity matrix. They are the information positions in this systematic generator. Bob's trapdoor is the Goppa support <em>L</em> and polynomial <em>g</em>. Classic McEliece instead encodes the non-identity block of a systematic parity-check matrix. Total set bits: ${setBits}.`;
}

/**
 * S·G·P scrambling, shown for real. Renders the structured generator G that
 * Bob holds and, on toggle, the scrambled public generator G_pub = S·G·P the
 * attacker sees — with the intermediate S·G (row-mixed) available too. Every
 * matrix here is genuinely computed by scrambleGenerator().
 */
function renderScrambleView(code: ToyGoppaCode, sc: ScrambledGenerator): string {
  const onesG = code.generator.reduce((a, r) => a + r.reduce((x, b) => x + b, 0), 0);
  const onesPub = sc.gPub.reduce((a, r) => a + r.reduce((x, b) => x + b, 0), 0);
  return `
  <div class="scramble" id="scramble-view">
    <h3 class="panel-subtitle">Mix the rows and permute the columns: G<sub>pub</sub> = S · G · P</h3>
    <p>This is the step that makes the public code <em>look random</em>. The browser uses a fixed teaching seed to choose the invertible row mixer <strong>S</strong> and the column permutation <strong>P</strong>. Reloading repeats the same matrices. Row mixing leaves the set of codewords unchanged. Column permutation relabels the coordinates and gives an equivalent code with the same distance. Bob can reverse the permutation to decode in the original coordinates. Each view is computed live in your browser.</p>
    <div class="scramble-toggle" role="group" aria-label="Choose which view of the generator to show">
      <button type="button" class="seg-btn is-active" id="scramble-bob" aria-pressed="true">Bob sees: structured G</button>
      <button type="button" class="seg-btn" id="scramble-mixed" aria-pressed="false">Step: S · G (rows mixed)</button>
      <button type="button" class="seg-btn" id="scramble-atk" aria-pressed="false">Attacker sees: G<sub>pub</sub></button>
    </div>
    <div class="scramble-stage">
      <div class="scramble-panel" id="scramble-figure">
        ${renderMatrixGrid(code.generator, `Structured generator G, ${code.k} by ${code.n}, filled cells are ones`)}
      </div>
      <p class="scramble-caption" id="scramble-caption" aria-live="polite">
        ${structuredGeneratorCaption(code, onesG)}
      </p>
    </div>
    <p class="panel-note">S is invertible, so multiplying by it only re-expresses the same set of codewords; P just relabels bit positions. The obvious structure is <em>hidden</em>, not destroyed. A matrix looking random in this toy display does not prove computational indistinguishability: structural attacks may use patterns the display cannot show. (Attacker's G<sub>pub</sub> has ${onesPub} set bits, and the tidy identity block is gone — but losing that block is a change of layout, not the hiding: what has to stay secret is which Goppa code this is.)</p>
  </div>`;
}

/* --- 30-second primer (newcomer on-ramp) ---------------------- */

function renderPrimer(): string {
  return `
  <section class="primer" aria-labelledby="primer-title">
    <h2 class="primer-title" id="primer-title">New here? 30-second primer</h2>
    <p class="primer-lede">Four words do all the heavy lifting on this page. If you meet them for the first time here, read this once and the panels below will click.</p>
    <dl class="primer-terms">
      <div class="primer-term">
        <dt>Error-correcting code</dt>
        <dd>A way of adding structured redundancy to data so a few flipped bits can be detected <em>and repaired</em>. A <strong>codeword</strong> is a valid, on-the-grid message; anything a few bits off can be snapped back to the nearest codeword.</dd>
      </div>
      <div class="primer-term">
        <dt>Syndrome</dt>
        <dd>The fingerprint the parity check leaves when bits are wrong. Multiply a received vector by the parity-check matrix <code>H</code>. The syndrome depends only on the error pattern because every codeword has zero syndrome. Within this toy code’s correction radius, a nonzero error pattern gives a nonzero syndrome. A zero syndrome tells you that the received vector is a codeword. With enough errors it could be a different codeword.</dd>
      </div>
      <div class="primer-term">
        <dt>Trapdoor</dt>
        <dd>A computation that is easy one way and hard to reverse — unless you hold a secret. Here the secret is <code>(L, g)</code>: with it, repairing errors is fast; without it, generic decoding is costly, while structural key-recovery attacks are another possible route.</dd>
      </div>
      <div class="primer-term">
        <dt>Why a random code is hard to decode</dt>
        <dd>Finding the error pattern behind a syndrome for a general code is <strong>syndrome decoding</strong> — NP-hard in the worst case. A scrambled Goppa public key looks random here, but that visual fact does not rule out a structural attack on this particular code family.</dd>
      </div>
    </dl>
    <p class="primer-note"><strong>Reading the hex.</strong> The field here is <strong>GF(16)</strong>, so every value is one of 16 elements written as a single hex digit (a <em>nibble</em>): <code>0…9</code> then <code>a…f</code>. When you see <code>a</code> below it means the field element 10, not the letter A.</p>
  </section>`;
}

/* --- Panel 1: Binary Goppa Codes (live) ----------------------- */

function renderPanel1(code: ToyGoppaCode, sc: ScrambledGenerator): string {
  return `
  <section class="panel" id="panel-1" aria-labelledby="p1-title">
    <h2 class="panel-title" id="p1-title">1. Binary Goppa Codes and the McEliece Trapdoor</h2>

    <p><strong>Error-correcting codes</strong> encode data so that even if errors are introduced, the original message can be recovered. Binary Goppa codes are a family of algebraic codes defined over GF(2<sup>m</sup>) by an irreducible Goppa polynomial g(z). Their algebraic structure is the <em>trapdoor</em>: the holder of (L, g) can correct up to <code>t</code> errors in polynomial time; everyone else sees a seemingly random linear code.</p>

    <h3 class="panel-subtitle">The 1978-style teaching construction</h3>
    <p>This panel forms a teaching public key as <code>G<sub>pub</sub> = S &middot; G<sub>goppa</sub> &middot; P</code>. The scramble matrix <strong>S</strong> and permutation matrix <strong>P</strong> conceal obvious structure in this view. Generic syndrome decoding is hard for random codes, but Classic McEliece also needs its masked Goppa keys to withstand <em>structural</em> attacks. A public-key distinguisher tests whether a key looks like one from a particular code family. A distinguisher alone gives no decoder, key recovery, or proof that the one-way decoding problem can be solved. The cited 2026 preprint estimates a separate key-recovery method under additional assumptions. See <a href="https://arxiv.org/abs/2610.31196">Fernandez, pp. 4–8 and 17–18</a>, for the distinction.</p>

    <div class="callout" role="note"><strong>Research status (October 6, 2026; version 0.5):</strong> <a href="https://eprint.iacr.org/2026/1984" target="_blank" rel="noopener noreferrer">Weis, ePrint 2026/1984</a> estimates each sparse linear-algebra run at 2<sup>89</sup>–2<sup>98</sup> bit operations without memory charges, 2<sup>107</sup>–2<sup>117</sup> with square-root charges for addressed memory, or 2<sup>117</sup>–2<sup>128</sup> with whole-memory accounting from the Classic McEliece security guide, across five candidate parameter sets. These are <strong>per-run costs</strong>: one recovery method needs 100–1,400 runs; the GIJS-based method needs one run. Production-scale estimates rest on four heuristic assumptions tested on small keys; completed recovery is on a toy-sized instance, not a production key. This is a preprint, not a practical break or a new standardization decision.</div>

    <p class="panel-note" id="research-cost-model">The ranges count the same estimated computation under different models. For a given parameter set, the lowest and highest estimates differ by about 28–30 in the base-2 exponent, mainly because they charge for memory differently. For mceliece348864, the estimated gap below its targeted NIST level is comparable to the spread between models. For the four larger submitted sets, every model leaves the estimate far below the targeted level. Both conclusions depend on the full-size assumptions. The browser measures only its toy calculation. <a href="https://arxiv.org/abs/2610.31196">Fernandez, pp. 15–18</a>.</p>

    <h3 class="panel-subtitle">This Page's Live Toy Code — GF(2<sup>4</sup>), n=${code.n}, k=${code.k}, t=${code.t}</h3>
    <p class="panel-note">Everything below is computed in your browser by the same code that powers Panel&nbsp;3. The submitted Classic McEliece shares the binary Goppa idea and uses much larger parameters. Its public key encodes the non-identity block T of a systematic parity-check matrix. The <a href="https://classic.mceliece.org/mceliece-spec-20221023.pdf">submission specification, §§4.2 and 5</a>, defines the exact key and KEM formats.</p>

    <div class="param-grid">
      <div class="param-item"><span class="param-key">Field</span><span class="param-val">GF(2<sup>4</sup>) = GF(16), prim. poly z<sup>4</sup>+z+1</span></div>
      <div class="param-item"><span class="param-key">Support set L</span><span class="param-val mono">[${code.support.map(toNibble).join(", ")}]</span></div>
      <div class="param-item"><span class="param-key">Goppa poly g(z)</span><span class="param-val mono">${polyStr(code.g)}</span></div>
      <div class="param-item"><span class="param-key">Corrects</span><span class="param-val">t = ${code.t} errors (min. distance ≥ ${2 * code.t + 1})</span></div>
    </div>

    <div class="matrix-grid" role="list" aria-label="Live matrices of the toy Goppa code">
      <div class="matrix-card" role="listitem">
        <h4>Parity-check H over GF(16) — ${code.t}×${code.n}</h4>
        <pre>${renderGFMatrix(code.parityGF)}</pre>
      </div>
      <div class="matrix-card" role="listitem">
        <h4>Binary H — ${code.parityBin.length}×${code.n}</h4>
        <pre>${renderBinMatrix(code.parityBin)}</pre>
      </div>
      <div class="matrix-card" role="listitem">
        <h4>Generator G — ${code.k}×${code.n}</h4>
        <pre>${renderBinMatrix(code.generator)}</pre>
      </div>
    </div>
    <p class="panel-note">H is shown as hex nibbles (each GF(16) element is 4 bits). Each generator row is a codeword: <code>H&middot;G<sup>T</sup> = 0</code>. The historical-style view below scrambles <strong>G</strong>. In this model <strong>(L, g)</strong> provides the decoding trapdoor.</p>

    ${renderScrambleView(code, sc)}
  </section>`;
}

/* --- Panel 2: Key Size Problem -------------------------------- */

function renderSizeCards(): string {
  const max = Math.max(...SIZE_COMPARISONS.map((e) => e.bytes));
  return SIZE_COMPARISONS.map((e) => {
    const width = barWidthPercent(e.bytes, max);
    const pct = percentOfMax(e.bytes, max);
    const belowMinimum = (e.bytes / max) * 100 < 2;
    return `
    <div class="size-card" role="listitem">
      <h4>${esc(e.name)}</h4>
      <span class="size-card-value">${e.bytes.toLocaleString()} bytes (${formatBytes(e.bytes)}) · ${pct} of the largest</span>
      <div class="meter" role="img" aria-label="Relative size: ${pct} of the largest key shown${belowMinimum ? ", drawn at the 2 percent minimum bar width" : ""}">
        <span class="meter-fill" style="width:${width}%"></span>
      </div>
      <span class="size-card-note">${esc(e.note)}</span>
    </div>`;
  }).join("");
}

function renderKemBars(): string {
  const max = Math.max(...KEM_PUBLIC_KEY_BENCHMARKS.map((k) => k.bytes));
  return KEM_PUBLIC_KEY_BENCHMARKS.map((k) => {
    const width = barWidthPercent(k.bytes, max);
    const pct = percentOfMax(k.bytes, max);
    const tag = schemeTag(k.name);
    const floored = width !== Math.round((k.bytes / max) * 100);
    return `
    <li class="bar-item" aria-label="${esc(k.name)}: ${k.bytes.toLocaleString()} bytes">
      <div class="bar-label">
        <span>${esc(k.name)}</span>
        <span class="bar-value">${k.bytes.toLocaleString()} B · ${pct}</span>
      </div>
      <div class="bar-track">
        <div class="bar-fill" data-scheme="${tag}" style="width:${width}%" role="img" aria-label="${pct} of the largest key shown${floored ? ", drawn at the 2 percent minimum bar width" : ""}"></div>
      </div>
    </li>`;
  }).join("");
}

function renderPanel2(): string {
  const mcelieceBytes = MCELIECE_348864_PUBLIC_KEY_BYTES;
  const mlKemBytes = KEM_PUBLIC_KEY_BENCHMARKS.find((entry) => entry.name === "ML-KEM-768")!.bytes;
  const rsaBytes = SIZE_COMPARISONS.find((entry) => entry.name === "RSA-2048 public key")!.bytes;
  const photoBytes = SIZE_COMPARISONS.find((entry) => entry.name === "Illustrative profile photo")!.bytes;
  return `
  <section class="panel" id="panel-2" aria-labelledby="p2-title">
    <h2 class="panel-title" id="p2-title">2. The Key Size Problem (Real Parameters)</h2>

    <p>The smallest submitted Classic McEliece parameter set — <strong>mceliece348864</strong> (submitted NIST Level 1; <strong>not included in the June 2026 ISO amendment</strong>) — has a <strong>261,120-byte</strong> public key — ${formatBytes(mcelieceBytes)} for one public key.</p>

    <h3 class="panel-subtitle">How Big Is ${formatBytes(mcelieceBytes)}?</h3>
    <div class="size-grid" role="list" aria-label="Public key size comparisons" aria-describedby="size-grid-note">
      ${renderSizeCards()}
    </div>
    <p class="panel-note" id="size-grid-note">Values below 2% of the largest key are drawn at a 2% minimum width so the bars stay visible. Use the displayed percentages or byte counts to compare those smaller entries.</p>

    <p>One McEliece public key equals <strong>~${Math.round(mcelieceBytes / mlKemBytes)}</strong> ML-KEM-768 keys or <strong>~${Math.round(mcelieceBytes / rsaBytes)}</strong> RSA-2048 keys. It is about <strong>${(mcelieceBytes / photoBytes).toFixed(1)} times</strong> the fixed 100 kB profile-photo example above.</p>

    <h3 class="panel-subtitle">Selected and candidate PQ KEMs by Public Key Size</h3>
    <ul class="bar-chart" aria-label="Public key size comparison bar chart">
      ${renderKemBars()}
    </ul>
    <p class="panel-note">Every scheme except McEliece is under 1% of the largest bar, so those bars are drawn at a 2% minimum width to stay visible. The percentage beside each label is the real one — read those, not the bar lengths, when comparing the small schemes with one another. HQC-128 (called HQC-1 in the <a href="https://pqc-hqc.org/doc/hqc_specifications_2026_10_12.pdf" target="_blank" rel="noopener noreferrer">12 October 2026 HQC specification, Table 9</a>) has a 2,241-byte public key.</p>

    <h3 class="panel-subtitle">Simulated Public-Key Preview</h3>
    <p>This preview shows 8,192 simulated bytes (8 KiB) out of 261,120 (255 KiB). These bytes illustrate the size of the submitted mceliece348864 public-key format. This exact parameter set was <strong>not included in the June 2026 ISO amendment</strong>, and NIST did not standardize Classic McEliece — see the 2025 and 2026 entries in Panel&nbsp;5. Scroll to feel the scale.</p>
    <label for="pk-hex" class="sr-only">Simulated public-key preview (8,192 bytes)</label>
    <textarea id="pk-hex" class="hex-dump" readonly aria-label="Simulated public-key preview, 8192 bytes">Generating…</textarea>

    <div class="callout">These are the storage and transmission costs of one submitted public key.</div>
  </section>`;
}

/* --- Panel 3: The toy KEM, working ---------------------------- */

function renderPanel3(code: ToyGoppaCode): string {
  const toySpace = syndromeSearchSpace(code.n, code.t);
  const toySecretInputs = 2 ** code.k * (toySpace - syndromeSearchSpace(code.n, code.t - 1));
  const submitted = CLASSIC_MCELIECE_PARAMS[0];
  const boundedPatterns = syndromeSearchSpace(submitted.n, submitted.t);
  const exactWeightPatterns = boundedPatterns - syndromeSearchSpace(submitted.n, submitted.t - 1);
  const exactWeightExponent = Math.round(Math.log2(exactWeightPatterns));
  return `
  <section class="panel" id="panel-3" aria-labelledby="p3-title">
    <h2 class="panel-title" id="p3-title">3. Encapsulation &amp; Decapsulation (Live Toy KEM)</h2>

    <p>This runs the <strong>real Goppa code from Panel&nbsp;1</strong> as a key-encapsulation mechanism. Alice picks a random message <code>m</code> and a weight-${code.t} error <code>e</code>, sends <code>C = m·G ⊕ e</code>, and the shared secret is <code>SHA-256(m ‖ e)</code>. Bob's trapdoor (L, g) lets him use Patterson decoding and derive the same secret for an unmodified ciphertext. Step&nbsp;3 uses exhaustive search as a comparison for this small code. Its pattern count describes the classroom search space. Other decoding and structural methods can have different costs.</p>

    <p class="panel-note" id="toy-kem-boundary"><strong>Teaching KEM boundary:</strong> this panel uses the unscrambled generator and a noisy codeword. The submitted Classic McEliece KEM transmits a syndrome and uses specified key derivation and implicit rejection. The larger parameter sizes in Panel&nbsp;2 do not change this panel's algorithms.</p>
    <p class="panel-note" id="toy-secret-encoding"><strong>Check the toy digest:</strong> Pack the message bits into one byte and the error-vector bits into two bytes, least-significant bit first within each byte. SHA-256 hashes those three bytes in that order. The result shows the first 8 of 32 digest bytes. The classroom input has only ${toySecretInputs.toLocaleString()} possible message-and-error pairs, so its security is limited by those inputs even when the wrap uses AES-256-GCM.</p>
    <p class="panel-note" id="implementation-boundary"><strong>Implementation security:</strong> this browser's Patterson trace is intentionally visible and variable-time. <a href="https://doi.org/10.46586/tches.v2024.i2.403-425">Fallnich et al., §§2.2.1–2.3</a>, use inversionless Berlekamp–Massey in a constant-time hardware decoding core for mceliece6960119. Their measurements cover that core. Full decapsulation also needs plaintext checks and SHAKE256. Timing behavior and physical leakage such as power need separate evaluation. <a href="https://opencryptology.org/2025/2043">Alexei, Choudary and Drăgoi</a> describe leakage in specific unprotected Berlekamp–Massey implementations. That evidence applies to those implementations.</p>

    <div id="aria-live-status" class="aria-status" role="status" aria-live="polite"></div>
    <div id="error-status" class="error-status" role="alert" aria-live="assertive"></div>

    <!-- Step 1: Encapsulation -->
    <div class="step" id="step-encap">
      <div class="step-header">
        <span class="step-number" aria-hidden="true">1</span>
        <span class="step-title">Encapsulation (Alice)</span>
      </div>
      <p>Sample a random ${code.k}-bit message and a weight-${code.t} error vector, then form the ciphertext <code>C = m·G ⊕ e</code>. After encapsulating you can <strong>tap any ciphertext bit</strong> to inject or clear errors yourself and watch how decoding responds.</p>
      <div class="btn-row">
        <button id="btn-encap" class="btn btn-primary" type="button" aria-label="Encapsulate: run encapsulation">Encapsulate</button>
        <button id="btn-tamper" class="btn btn-secondary" type="button" disabled aria-label="Exceed correction radius: raise the error weight beyond it">Exceed correction radius</button>
      </div>
      <div id="out-encap" class="output-area" role="status" aria-live="polite" aria-label="Encapsulation output"></div>
    </div>

    <!-- Step 2: Decapsulation -->
    <div class="step" id="step-decap">
      <div class="step-header">
        <span class="step-number" aria-hidden="true">2</span>
        <span class="step-title">Decapsulation (Bob — has the trapdoor)</span>
      </div>
      <p>For a nonzero syndrome, Patterson's algorithm inverts S(z), takes a square root, splits via the extended Euclidean algorithm, and forms the error locator σ(z). Within the correction radius, its roots identify the flipped positions.</p>
      <div class="btn-row">
        <button id="btn-decap" class="btn btn-primary" type="button" disabled aria-label="Decapsulate: run Patterson decapsulation">Decapsulate</button>
      </div>
      <div id="out-decap" class="output-area" role="status" aria-live="polite" aria-label="Decapsulation output"></div>
    </div>

    <!-- Step 3: Attacker view -->
    <div class="step" id="step-attack">
      <div class="step-header">
        <span class="step-number" aria-hidden="true">3</span>
        <span class="step-title">Attacker (no trapdoor)</span>
      </div>
      <p>This button runs brute-force decoding against the toy code. Real-parameter attackers can also target hidden Goppa structure; the 2026 preprint estimates a cheaper, still impractical key-recovery route. This demo does not implement that attack.</p>
      <div class="panel-note" id="decoding-cost-scope">
        <p><strong>Compare pattern counts.</strong> The toy search has ${toySpace.toLocaleString()} possible patterns of weight at most ${code.t}. The count includes the zero pattern. The search can stop at a match.</p>
        <p>At the submitted mceliece348864 parameters, sampling exactly ${submitted.t} errors in ${submitted.n.toLocaleString()} positions gives about 2<sup>${exactWeightExponent}</sup> patterns. This counts possible inputs. Generic information-set decoding and conditional structural key-recovery estimates use different models and do not enumerate that entire set.</p>
        <p>The secret Goppa structure lets the receiver decode without exhaustive search. This lab provides no operation count or runtime for a full-size decoder. See the <a href="https://classic.mceliece.org/mceliece-spec-20221023.pdf">Classic McEliece specification, §§4.4, 5.4 and 5.6</a>.</p>
      </div>
      <div class="btn-row">
        <button id="btn-attack" class="btn btn-secondary" type="button" disabled aria-label="Run brute-force attack: brute-force syndrome decoding">Run brute-force attack</button>
      </div>
      <div id="out-attack" class="output-area" role="status" aria-live="polite" aria-label="Attacker output"></div>
    </div>

    <!-- Step 4: AES-256-GCM -->
    <div class="step" id="step-aes">
      <div class="step-header">
        <span class="step-number" aria-hidden="true">4</span>
        <span class="step-title">AES-256-GCM Wrap (KEM + DEM)</span>
      </div>
      <p>Alice derives an AES-256-GCM key from her encapsulated secret and encrypts. Bob derives his key from his recovered secret and authenticates and decrypts the message.</p>
      <p>The encrypted payload has the same byte length as the UTF-8 input. Web Crypto appends a 16-byte authentication tag, even when the input is empty. The demo generates and shows the 12-byte IV separately.</p>
      <div class="input-group">
        <label for="aes-message">Message to encrypt</label>
        <textarea id="aes-message" rows="2">Classic McEliece: binary Goppa codes since 1978.</textarea>
      </div>
      <div class="btn-row">
        <button id="btn-encrypt" class="btn btn-primary" type="button" disabled aria-label="Encrypt message with AES-256-GCM">Encrypt</button>
        <button id="btn-decrypt" class="btn btn-secondary" type="button" disabled aria-label="Decrypt ciphertext">Decrypt</button>
      </div>
      <div id="out-aes" class="output-area" role="status" aria-live="polite" aria-label="AES encryption and decryption output"></div>
    </div>
  </section>`;
}

/* --- Panel 4: Tradeoff Visualization -------------------------- */

function renderComparisonRows(): string {
  return COMPARISON_ROWS.map((r) => {
    const isHighlight = r.scheme.toLowerCase().includes("mceliece");
    return `
    <tr${isHighlight ? ' class="row-highlight"' : ""}>
      <th scope="row">${esc(r.scheme)}</th>
      <td>${r.publicKeyBytes.toLocaleString()} B</td>
      <td>${r.ciphertextBytes.toLocaleString()} B</td>
      <td>${formatCycles(r.keygenCycles)}</td>
      <td>${formatCycles(r.encapCycles)}</td>
      <td>${formatCycles(r.decapCycles)}</td>
      <td>${esc(r.securityAssumption)}</td>
      <td>${esc(r.historicalReference)}</td>
    </tr>`;
  }).join("");
}

function renderUseCases(): string {
  const cases = [
    { title: "Long-term archival encryption", desc: "Data that must remain secret for 50+ years. Evaluate structural-attack estimates and algorithmic diversity as well as key size.", rec: "moderate", recLabel: "McEliece: avoid for new applications (BSI)" },
    { title: "Government / military high-assurance", desc: "Maximum cryptanalytic confidence required. Review current attack estimates and deployment guidance before choosing parameters.", rec: "moderate", recLabel: "McEliece: avoid for new applications (BSI)" },
    { title: "Hybrid key-establishment designs", desc: "Classic McEliece plus ML-KEM combines two post-quantum components with different assumptions. A post-quantum/traditional hybrid instead includes a traditional component, such as elliptic-curve Diffie–Hellman. Both designs require a combiner.", rec: "moderate", recLabel: "McEliece: avoid for new applications (BSI)" },
    { title: "Store now, decrypt later threat model", desc: "Adversary records today, breaks crypto later. Code-based diversity can help, but evaluate current structural-attack estimates and key size.", rec: "moderate", recLabel: "McEliece: avoid for new applications (BSI)" },
    { title: "General TLS / web traffic", desc: "Latency and bandwidth constrained. ML-KEM is the practical choice here.", rec: "weak", recLabel: "McEliece: poor fit — use ML-KEM" },
    { title: "IoT / constrained devices", desc: "Memory and bandwidth extremely limited. McEliece key sizes are prohibitive.", rec: "weak", recLabel: "McEliece: poor fit — use ML-KEM" }
  ];
  return cases.map((c) => `
    <div class="use-case-card" role="listitem">
      <h4>${esc(c.title)}</h4>
      <p>${esc(c.desc)}</p>
      <span class="recommend-tag ${c.rec}">${esc(c.recLabel)}</span>
    </div>`).join("");
}

function renderPanel4(): string {
  return `
  <section class="panel" id="panel-4" aria-labelledby="p4-title">
    <h2 class="panel-title" id="p4-title">4. The Tradeoff Visualization</h2>

    <p>Among the parameter sets in this table, <strong>mceliece348864</strong> has the smallest ciphertext and the largest public key. This submitted Level 1 set was excluded from the June 2026 ISO amendment.</p>

    <p><strong>Where these numbers come from.</strong> The two kinds of column have different provenance and are labelled separately rather than presented as one measurement set. <em>Sizes</em> are specification figures — for Classic McEliece these are the Round 4 values (specification of 23 October 2022), in which the 32-byte confirmation hash was dropped from the ciphertext and it fell from 128 bytes to 96; older Round 3 write-ups still quote 128. HQC-128/1 uses the <a href="https://pqc-hqc.org/doc/hqc_specifications_2026_10_12.pdf" target="_blank" rel="noopener noreferrer">12 October 2026 HQC specification, Table 9</a> (2,241-byte public key, 4,433-byte ciphertext). <em>Cycle counts</em> are archived Round 3 submission reference benchmarks on Haswell, not performance measurements of those current specification versions or a current deployment ranking.</p>

    <div class="table-wrap" role="region" aria-label="KEM comparison table" tabindex="0">
      <table class="comparison-table">
        <caption class="sr-only">mceliece348864 vs ML-KEM-512 vs BIKE-L1 vs HQC-128</caption>
        <thead>
          <tr>
            <th scope="col">Scheme</th>
            <th scope="col">Public key</th>
            <th scope="col">Ciphertext</th>
            <th scope="col">Keygen</th>
            <th scope="col">Encap</th>
            <th scope="col">Decap</th>
            <th scope="col">Security assumption</th>
            <th scope="col">Historical reference</th>
          </tr>
        </thead>
        <tbody>
          ${renderComparisonRows()}
        </tbody>
      </table>
    </div>

    <div class="callout"><strong>Key insight:</strong> The dates identify historical milestones: the <a href="https://ntrs.nasa.gov/api/citations/19780016269/downloads/19780016269.pdf#page=123">original 1978 McEliece proposal</a> and the <a href="https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-1-submissions">2017 NIST submissions</a>. Evaluating security calls for current cryptanalytic evidence for the specific parameter set.</div>

    <div class="callout" role="note" data-testid="bsi-guidance"><strong>BSI deployment guidance — October 1, 2026:</strong> <a href="https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/Classic-McEliece_261001.html" target="_blank" rel="noopener noreferrer">BSI advises against using Classic McEliece in new developments or when planning new cryptographic applications.</a> BSI reports no current practical attack on its recommended parameter sets. This is deployment guidance, not an ISO withdrawal or a change to NIST’s 2025 decision; earlier TR-02102-1 recommendations were limited to hybrid use.</div>

    <h3 class="panel-subtitle">Historical Use Cases and Current Deployment Guidance</h3>
    <p>Quantum computers already exist. Fault tolerance keeps errors in check during a calculation. Q-Day would require enough capacity and speed to break a deployed public-key system in practice. Post-quantum schemes run on ordinary computers and aim to withstand that future capability. See <a href="https://www.rfc-editor.org/rfc/rfc9794.html#section-3">RFC 9794 §3</a> for the distinction between post-quantum/traditional and all-post-quantum hybrids.</p>
    <div class="use-case-grid" role="list" aria-label="Use case matrix">
      ${renderUseCases()}
    </div>
  </section>`;
}

/* --- Panel 5: Cryptanalysis since the original 1978 PKE ------ */

function renderPanel5(): string {
  const events = [
    { year: "1978", text: "Robert McEliece proposes a code-based public-key cryptosystem using binary Goppa codes. First practical code-based encryption." },
    { year: "1986", text: "Harald Niederreiter publishes the dual formulation via syndrome decoding, establishing the twin pillars of code-based crypto." },
    { year: "1992", text: "Sidelnikov-Shestakov attack breaks generalized Reed-Solomon McEliece variants; binary Goppa parameters resist that specific method. This does not validate the whole structural assumption." },
    { year: "2008", text: "Bernstein, Lange, Peters improve information-set decoding. At the time, the best published generic attacks remained exponential and parameters were adjusted." },
    { year: "2017", text: "The later Classic McEliece KEM is submitted to NIST's PQC process. It advances through all four rounds." },
    { year: "2022", text: "NIST selects CRYSTALS-Kyber for standardization; it later becomes ML-KEM in FIPS 203 (2024). Classic McEliece continues as a Round 4 candidate." },
    { year: "2025", text: "NIST IR 8545 selects HQC for standardization, not Classic McEliece. The report describes ISO work then in progress." },
    { year: "June 2026", text: "ISO/IEC 18033-2:2006/Amd 2:2026 standardizes selected Classic McEliece parameter sets. The amendment covers the 460896, 6688128, 6960119 and 8192128 families. The 348864 set used for the size comparisons is outside its scope." },
    { year: "August 2026", text: "Hemmert and Wiemers publish a distinguisher at CRYPTO 2026. It tells certain alternant and Goppa codes apart from general linear codes. Their experiments use smaller parameters. Their Classic McEliece analysis estimates the cost of distinguishing and does not recover private keys." },
    { year: "October 2026", text: "Weis (ePrint 2026/1984) estimates structural key recovery below generic ISD costs for the candidate sets. A toy key is recovered; full-size estimates include heuristics and do not show a practical break." },
    { year: "November 24, 2026", text: "In their revised preprint, Chai and Fan report recovering private keys for three more public TII Track-2 challenges (TII-237, TII-235 and TII-185). Practical key recovery at Classic McEliece parameters remains undemonstrated. The full-size costs in the October entry are heuristic estimates. The browser runs only the toy GF(16) Goppa demonstration." }
  ];

  const timeline = events.map((e) => `
    <li class="timeline-item">
      <span class="timeline-year">${e.year}</span>
      <span class="timeline-text">${esc(e.text)}</span>
    </li>`).join("");

  return `
  <section class="panel" id="panel-5" aria-labelledby="p5-title">
    <h2 class="panel-title" id="p5-title">5. From 1978 Public-Key Encryption to Classic McEliece</h2>

    <p>The <strong>1978 McEliece construction was public-key encryption</strong>. Today's <strong>Classic McEliece KEM</strong> builds on that code-based line; it was submitted to NIST in 2017. The original proposal was ${MCELIECE_YEARS} calendar years ago. The timeline traces how the design and the evidence changed.</p>

    <ul class="timeline" aria-label="Classic McEliece cryptanalysis timeline">
      ${timeline}
    </ul>
    <p class="panel-note">See the <a href="https://classic.mceliece.org/iso.html">Classic McEliece team’s list of ISO/IEC parameter sets</a> for the exact variants covered by the June amendment.</p>
    <p class="panel-note">For the August milestone, see <a href="https://doi.org/10.1007/978-3-032-35398-6_7">Hemmert and Wiemers, <em>Distinguishing Goppa Codes Using Higher-Order Vanishing</em></a>. Distinguishing a code reveals structure. Decoding or recovering a private key requires additional evidence.</p>

    <h3 class="panel-subtitle">Known Quantum Attacks</h3>
    <p>For <strong>generic information-set decoding (ISD)</strong>, known quantum improvements provide Grover-like or quantum-walk speedups rather than a known polynomial-time decoder. That is a statement about known generic attacks, not a theorem excluding arbitrary quantum structural attacks. Whether quantum computers materially accelerate the sparse-linear-algebra stage in the newer structural work remains an open question.</p>

    <h3 class="panel-subtitle">The Conservative Choice</h3>
    <p>Lattice cryptanalysis is younger and still in motion, but it is worth being exact about what has actually moved. The subfield and "overstretched" NTRU attacks (Albrecht&ndash;Bai&ndash;Ducas, CRYPTO 2016; Kirchner&ndash;Fouque, EUROCRYPT 2017) break NTRU instances whose modulus is very large relative to the dimension &mdash; the regime used by some FHE and graded-encoding constructions. They do <strong>not</strong> apply to ML-KEM's Module-LWE parameters, and citing them as progress against Kyber would be a category error.</p>

    <p>ML-KEM has not been broken and nothing has invalidated its parameters. Classic McEliece's assumption has been studied since 1978, but its cost estimate is still evolving too. The 2026 structural key-recovery estimates are below generic ISD figures under stated heuristic and memory-model assumptions; no production-size key recovery has been demonstrated. Long-term deployments should evaluate that uncertainty alongside the benefit of a distinct code-based assumption.</p>

    <div class="callout"><strong>Sources:</strong> <a href="https://www.iso.org/standard/86890.html" target="_blank" rel="noopener noreferrer">ISO/IEC 18033-2, Amendment 2 (June 2026)</a>; <a href="https://classic.mceliece.org/index.html" target="_blank" rel="noopener noreferrer">Classic McEliece project: 1978 encryption and later KEM</a>; <a href="https://classic.mceliece.org/nist.html" target="_blank" rel="noopener noreferrer">2017 NIST submission</a>; <a href="https://doi.org/10.1515/dma.1992.2.4.439" target="_blank" rel="noopener noreferrer">Sidelnikov &amp; Shestakov, "On insecurity of cryptosystems based on generalized Reed-Solomon codes", <em>Discrete Mathematics and Applications</em> 2(4), 1992</a>; <a href="https://csrc.nist.gov/pubs/fips/203/final" target="_blank" rel="noopener noreferrer">FIPS 203 (ML-KEM, August 2024)</a>; <a href="https://csrc.nist.gov/pubs/ir/8545/final" target="_blank" rel="noopener noreferrer">NIST IR 8545 (March 2025, final Round 4 status)</a>; <a href="https://eprint.iacr.org/2026/1984" target="_blank" rel="noopener noreferrer">Weis (ePrint 2026/1984, preprint)</a>; <a href="https://opencryptology.org/2026/2993" target="_blank" rel="noopener noreferrer">Chai and Fan (ePrint 2026/2993, revised November 24)</a>.</div>
  </section>`;
}

/* --- Cross Links & Footer ------------------------------------- */

function renderCrossLinks(): string {
  const links = [
    { href: "https://systemslibrarian.github.io/crypto-lab-bike-vault/", label: "crypto-lab-bike-vault" },
    { href: "https://systemslibrarian.github.io/crypto-lab-hqc-vault/", label: "crypto-lab-hqc-vault" },
    { href: "https://systemslibrarian.github.io/crypto-lab-kyber-vault/", label: "crypto-lab-kyber-vault" },
    { href: "https://systemslibrarian.github.io/crypto-compare/", label: "crypto-compare (KEM category)" }
  ];
  const badges = links.map((l) =>
    `<a href="${l.href}" class="badge-link" target="_blank" rel="noopener noreferrer" aria-label="Open ${l.label}">${esc(l.label)}</a>`
  ).join("");

  return `
  <nav class="cross-links" aria-label="Related demos">
    <h2>Related Demos</h2>
    <div class="badge-grid">${badges}</div>
  </nav>`;
}

function renderFooter(): string {
  return `
  <footer class="demo-footer" aria-label="Footer">
    <p class="footer-related">Related demos:
      <a href="https://systemslibrarian.github.io/crypto-lab-bike-vault/" class="badge-link" target="_blank" rel="noopener noreferrer" aria-label="Open crypto-lab-bike-vault">crypto-lab-bike-vault</a>
      <a href="https://systemslibrarian.github.io/crypto-lab-hqc-vault/" class="badge-link" target="_blank" rel="noopener noreferrer" aria-label="Open crypto-lab-hqc-vault">crypto-lab-hqc-vault</a>
      <a href="https://systemslibrarian.github.io/crypto-lab-kyber-vault/" class="badge-link" target="_blank" rel="noopener noreferrer" aria-label="Open crypto-lab-kyber-vault">crypto-lab-kyber-vault</a>
      <a href="https://systemslibrarian.github.io/crypto-lab-syndrome-drain/" class="badge-link" target="_blank" rel="noopener noreferrer" aria-label="Open crypto-lab-syndrome-drain">crypto-lab-syndrome-drain</a>
      <a href="https://systemslibrarian.github.io/crypto-lab-pq-families/" class="badge-link" target="_blank" rel="noopener noreferrer" aria-label="Open crypto-lab-pq-families">crypto-lab-pq-families</a>
    </p>
    <p class="scripture">&ldquo;So whether you eat or drink or whatever you do, do it all for the glory of God.&rdquo; &mdash; 1 Corinthians 10:31</p>
    <a href="https://github.com/systemslibrarian/crypto-lab-mceliece-gate" class="github-badge"
       target="_blank" rel="noopener noreferrer" aria-label="systemslibrarian/crypto-lab-mceliece-gate: view source on GitHub">
      <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.65 7.65 0 0 1 2-.27c.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z"/></svg>
      systemslibrarian/crypto-lab-mceliece-gate
    </a>
  </footer>`;
}

/* ======================================================================
   Layout Assembly
   ====================================================================== */

function buildPage(code: ToyGoppaCode, sc: ScrambledGenerator): string {
  return `
  <div class="app-container">
    ${renderHeader()}
    ${renderChips()}
    ${renderWhyMatters()}
    <main id="main-content" tabindex="-1">
      ${renderPrimer()}
      ${renderPanel1(code, sc)}
      ${renderPanel2()}
      ${renderPanel3(code)}
      ${renderPanel4()}
      ${renderPanel5()}
    </main>
    <section id="challenge" class="challenge-shell" aria-label="Challenge"></section>
    ${renderCrossLinks()}
    ${renderFooter()}
  </div>`;
}

/* ======================================================================
   Interactivity
   ====================================================================== */

function q<T extends HTMLElement>(id: string): T | null {
  return document.getElementById(id) as T | null;
}

function show(id: string, html: string): void {
  const el = q<HTMLDivElement>(id);
  if (el) {
    el.innerHTML = html;
    el.classList.add("visible");
  }
}

function clearOut(id: string): void {
  const el = q<HTMLDivElement>(id);
  if (el) { el.innerHTML = ""; el.classList.remove("visible"); }
}

function setStatus(text: string): void {
  const s = q<HTMLDivElement>("aria-live-status");
  if (s) s.textContent = text;
}

function setError(text: string): void {
  const s = q<HTMLDivElement>("error-status");
  if (s) s.textContent = text;
}

async function initPanel2(params: McElieceParams): Promise<void> {
  setStatus("Building simulated bytes for the mceliece348864 size preview…");
  const keypair = await generateKeypair(params);
  const hex = toHex(keypair.publicKey.slice(0, 8192), true);
  const hexArea = q<HTMLTextAreaElement>("pk-hex");
  if (hexArea) hexArea.value = hex;
  setStatus(`Simulated preview ready. Showing 8,192 of ${params.publicKeyBytes.toLocaleString()} bytes.`);
}

/**
 * Wire the structured/mixed/scrambled toggle in Panel 1. Re-renders the
 * matrix grid and caption in place; the three views are the real G, S·G,
 * and G_pub = S·G·P from scrambleGenerator().
 */
function initScrambleView(code: ToyGoppaCode, sc: ScrambledGenerator): void {
  const bob = q<HTMLButtonElement>("scramble-bob");
  const mixed = q<HTMLButtonElement>("scramble-mixed");
  const atk = q<HTMLButtonElement>("scramble-atk");
  const figure = q<HTMLDivElement>("scramble-figure");
  const caption = q<HTMLParagraphElement>("scramble-caption");
  if (!bob || !mixed || !atk || !figure || !caption) return;

  const buttons = [bob, mixed, atk];
  const ones = (m: number[][]): number =>
    m.reduce((a, r) => a + r.reduce((x, b) => x + b, 0), 0);

  const views = {
    bob: {
      btn: bob,
      matrix: code.generator,
      label: `Structured generator G, ${code.k} by ${code.n}`,
      caption: structuredGeneratorCaption(code, ones(code.generator))
    },
    mixed: {
      btn: mixed,
      matrix: sc.mixed,
      label: `Row-mixed matrix S times G, ${code.k} by ${code.n}`,
      caption: `<strong>S · G (rows mixed).</strong> Multiplying by the invertible S adds rows together, so the clean identity block is already gone — but the columns have not moved yet. Set bits: ${ones(sc.mixed)}.`
    },
    atk: {
      btn: atk,
      matrix: sc.gPub,
      label: `Scrambled public generator G_pub, ${code.k} by ${code.n}`,
      caption: `<strong>Attacker sees G<sub>pub</sub> = S · G · P.</strong> The permutation P has now relabeled the coordinates. This is the teaching public generator in the permuted coordinates. The identity block has gone too, but that part carries no secret: Classic McEliece publishes a systematic-form key and relies on (L, g) staying hidden. Set bits: ${ones(sc.gPub)}.`
    }
  } as const;

  const select = (key: keyof typeof views): void => {
    const v = views[key];
    buttons.forEach((b) => {
      const active = b === v.btn;
      b.classList.toggle("is-active", active);
      b.setAttribute("aria-pressed", String(active));
    });
    const rowsExpanded = figure.querySelector<HTMLDetailsElement>(".matrix-rows")?.open;
    figure.innerHTML = renderMatrixGrid(v.matrix, v.label, rowsExpanded);
    caption.innerHTML = v.caption;
    setStatus(v.label);
  };

  bob.addEventListener("click", () => select("bob"));
  mixed.addEventListener("click", () => select("mixed"));
  atk.addEventListener("click", () => select("atk"));
}

function initPanel3(code: ToyGoppaCode): void {
  const btnEncap = q<HTMLButtonElement>("btn-encap");
  const btnTamper = q<HTMLButtonElement>("btn-tamper");
  const btnDecap = q<HTMLButtonElement>("btn-decap");
  const btnAttack = q<HTMLButtonElement>("btn-attack");
  const btnEncrypt = q<HTMLButtonElement>("btn-encrypt");
  const btnDecrypt = q<HTMLButtonElement>("btn-decrypt");
  if (!btnEncap || !btnTamper || !btnDecap || !btnAttack || !btnEncrypt || !btnDecrypt) return;

  let enc: ToyEncapsulation | null = null;
  let channel: number[] = []; // what Bob receives (possibly tampered)
  let tampered = false;
  let aesKeys: { sender: CryptoKey; receiver: CryptoKey } | null = null;
  let encryptedData: { iv: Uint8Array; ciphertext: Uint8Array } | null = null;

  let channelRevision = 0;
  let messageRevision = 0;
  const clearMessageResult = (): void => {
    messageRevision++;
    encryptedData = null;
    btnDecrypt.disabled = true;
    btnEncrypt.disabled = aesKeys === null;
    clearOut("out-aes");
  };

  q<HTMLTextAreaElement>("aes-message")?.addEventListener("input", () => {
    clearMessageResult();
    if (aesKeys) {
      setError("");
      setStatus("Message edited. Encrypt the current text to start a new round trip.");
    }
  });

  const resetDownstream = (): void => {
    channelRevision++;
    btnDecap.disabled = enc === null;
    btnAttack.disabled = true;
    aesKeys = null;
    clearMessageResult();
    clearOut("out-decap");
    clearOut("out-attack");
  };

  const currentWeight = (): number =>
    enc ? channel.reduce((acc, bit, i) => acc + (bit !== enc!.codeword[i] ? 1 : 0), 0) : 0;

  /** Update just the live weight readout + over-radius warning, no re-render. */
  const refreshWeight = (): void => {
    const weight = currentWeight();
    const w = q<HTMLSpanElement>("ct-weight");
    if (w) w.textContent = String(weight);
    const warn = q<HTMLParagraphElement>("ct-warn");
    if (warn) warn.hidden = weight <= code.t;
  };

  const renderEncap = (): void => {
    if (!enc) return;
    show("out-encap", `
      <p><strong>Random message m (${code.k} bits):</strong></p>
      ${renderBitVector(enc.message)}
      <p><strong>Codeword m·G (${code.n} bits):</strong></p>
      ${renderBitVector(enc.codeword)}
      <p><strong>Error vector e:</strong> weight ${enc.errorPositions.length}, positions [${enc.errorPositions.join(", ")}]</p>
      <p><strong>Ciphertext C = m·G ⊕ e</strong> — tap any bit to add or remove an error:</p>
      ${renderEditableCiphertext(channel, enc.codeword)}
      <p class="panel-note">Current error weight: <strong id="ct-weight">${currentWeight()}</strong> / correction radius t = ${code.t}.</p>
      <p class="inline-warn" id="ct-warn" role="note"${currentWeight() <= code.t ? " hidden" : ""}>⚠ Error weight exceeds t = ${code.t}: Patterson decoding should now fail or produce the wrong secret.</p>
      <p><strong>Alice's shared secret K<sub>A</sub>:</strong> <span class="result-mono">${secretHex(enc.sharedSecret)}</span></p>
    `);
  };

  /** Toggle one ciphertext bit in place (preserves keyboard focus). */
  const toggleBit = (i: number, btn: HTMLButtonElement): void => {
    if (!enc) return;
    channel[i] ^= 1;
    const bit = channel[i];
    const isErr = bit !== enc.codeword[i];
    btn.textContent = String(bit);
    btn.classList.toggle("one", bit === 1);
    btn.classList.toggle("flipped", isErr);
    btn.setAttribute("aria-pressed", String(isErr));
    btn.setAttribute(
      "aria-label",
      `ciphertext bit ${i}, value ${bit}${isErr ? ", error — activate to clear" : " — activate to flip"}`
    );
    tampered = true;
    refreshWeight();
    resetDownstream();
    setStatus(`Bit ${i} toggled. Error weight is now ${currentWeight()}.`);
  };

  // Delegate clicks on the editable ciphertext bits.
  const outEncap = q<HTMLDivElement>("out-encap");
  outEncap?.addEventListener("click", (ev) => {
    const target = (ev.target as HTMLElement)?.closest<HTMLButtonElement>("button[data-bit]");
    if (target) toggleBit(Number(target.dataset.bit), target);
  });

  // Step 1: Encapsulate
  btnEncap.addEventListener("click", async () => {
    if (btnEncap.getAttribute("aria-busy") === "true") return;
    btnEncap.setAttribute("aria-busy", "true");
    btnEncap.setAttribute("aria-disabled", "true");
    btnTamper.disabled = true;
    enc = null;
    channel = [];
    clearOut("out-encap");
    resetDownstream();
    setError("");
    setStatus("Encapsulating…");
    try {
      enc = await encapsulate(code);
      channel = enc.ciphertext.slice();
      tampered = false;
      renderEncap();
      btnTamper.disabled = false;
      resetDownstream();
      setStatus(`Encapsulated. ${enc.errorPositions.length} errors injected. Proceed to decapsulation.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Encapsulation failed");
      setStatus("Encapsulation did not complete.");
    } finally {
      btnEncap.removeAttribute("aria-busy");
      btnEncap.removeAttribute("aria-disabled");
    }
  });

  // Step 1b: Tamper — add as many fresh errors as the current learner-edited
  // state needs to reach t + 1. A single flip is insufficient after the learner
  // has cleared one or more of the encapsulation errors.
  btnTamper.addEventListener("click", () => {
    if (!enc) return;
    setError("");
    const buf = new Uint32Array(1);
    crypto.getRandomValues(buf);
    let pos = buf[0] % code.n;
    const isError = (i: number): boolean => channel[i] !== enc!.codeword[i];
    let needed = Math.max(0, code.t + 1 - currentWeight());
    let checked = 0;
    while (needed > 0 && checked < code.n) {
      if (!isError(pos)) {
        channel[pos] ^= 1;
        needed -= 1;
      }
      pos = (pos + 1) % code.n;
      checked += 1;
    }
    tampered = true;
    renderEncap();
    resetDownstream();
    const weight = currentWeight();
    setStatus(`Ciphertext tampered: error weight ${weight} exceeds the correction radius t = ${code.t}.`);
  });

  // Step 2: Decapsulate (Patterson)
  btnDecap.addEventListener("click", async () => {
    if (!enc) return;
    const original = enc;
    const received = channel.slice();
    resetDownstream();
    const revision = channelRevision;
    btnDecap.disabled = true;
    setError("");
    setStatus("Running Patterson decoding…");
    try {
      const { trace, sharedSecret } = await decapsulate(code, received);
      if (revision !== channelRevision) return;
      const match = trace.success && toHex(sharedSecret) === toHex(original.sharedSecret);
      const keys = match
        ? await Promise.all([deriveAesKey(original.sharedSecret), deriveAesKey(sharedSecret)])
        : null;
      if (revision !== channelRevision) return;
      const correctedSet = new Set<number>(trace.errorPositions);
      // `trace.success` is the code's OWN check that the corrected vector has a
      // zero syndrome, i.e. that it landed on a codeword. Over a complete census
      // of all 65,536 received vectors it is false for all 30,464 vectors more
      // than t away from a codeword — one possible outcome after pressing "Exceed correction
      // radius." The other outcome is decoding to a different codeword. Those three labels below used to be
      // printed unconditionally, so in every one of those states the page called
      // a non-codeword a "Corrected codeword", called bits that were never sent a
      // "Recovered message", and called σ's roots "located error positions".
      const decoded = trace.success;
      const originalCodeword = decoded && trace.corrected.every((bit, i) => bit === original.codeword[i]);
      const weight = currentWeight();
      const zeroSyndrome = trace.T === null;
      show("out-decap", `
        ${zeroSyndrome ? "" : `<p class="pchain-intro">Patterson looks for an error locator whose roots identify bit corrections. Open “why this step” to see how each transform contributes. Past the correction radius, the locator may describe a correction to a different codeword.</p>`}
        ${renderPattersonStep(
          "Syndrome S(z) = Σ<sub>positions i with received bit rᵢ = 1</sub> 1/(z−α<sub>i</sub>) mod g:",
          polyStr(trace.syndrome),
          "the error's parity signature",
          "Bob sums over the 1 bits of the received vector r. Because the codeword contributes zero, this sum equals the syndrome of the unknown error pattern. Different patterns can share a syndrome. Within the correction radius, the syndrome identifies at most one pattern."
        )}
        ${zeroSyndrome ? `<p class="pchain-intro">Zero syndrome: the received vector is already a codeword. Code membership alone cannot identify Alice’s original codeword. The decoder skips inversion, square root and the Euclidean split. The decoder uses the constant locator σ(z) = 1 and flips no bits.</p>` : ""}
        ${trace.T ? renderPattersonStep(
          "T(z) = S(z)<sup>−1</sup> mod g:",
          polyStr(trace.T),
          "prepare the key equation",
          "The decoder uses the private Goppa polynomial g(z) to invert the nonzero syndrome. This produces an input to the square-root and split steps. The resulting locator, computed after those steps, is what the decoder evaluates for roots."
        ) : ""}
        ${trace.R ? renderPattersonStep(
          "R(z) = √(T+z) mod g:",
          polyStr(trace.R),
          "factor the locator into a solvable size",
          "Taking the square root of T(z)+z (a real operation in a characteristic-2 field) sets up a split via the extended Euclidean algorithm into two smaller polynomials α and β. Splitting keeps their degrees within the correction radius t, so the locator we build next is guaranteed solvable when there are ≤ t errors."
        ) : ""}
        ${zeroSyndrome ? "" : renderPattersonStep(
          "Error locator σ(z) = α² + z·β²:",
          polyStr(trace.sigma),
          originalCodeword ? "identify the flipped positions" : "locate candidate corrections",
          originalCodeword
            ? "This is the payoff. σ(z) is assembled from the split so that σ(α<sub>i</sub>) = 0 exactly at the support elements α<sub>i</sub> where an error occurred. Evaluate it across the support set (table below) and every zero points at a flipped bit — errors located, no searching required."
            : "That correspondence — σ(α<sub>i</sub>) = 0 exactly where an error occurred — holds only when the error weight is at most t. Past that radius the roots are only candidates. If subtracting them gives a zero syndrome, the result is a codeword, but it may be a different codeword from the one Alice sent."
        )}
        <p><strong>${originalCodeword ? "Located error positions (roots of σ)" : "Roots of σ — candidate correction positions"}:</strong> [${trace.errorPositions.join(", ")}]</p>
        ${trace.errorPositions.length ? renderSigmaTable(code, trace.sigma, originalCodeword) : ""}
        ${decoded
          ? `<p><strong>${originalCodeword ? "Corrected codeword" : "Candidate codeword"}:</strong></p>
        ${renderBitVector(trace.corrected, correctedSet)}
        <p><strong>${originalCodeword ? "Recovered message" : "Message decoded from the different codeword"}:</strong></p>
        ${renderBitVector(trace.message)}
        <p><strong>Bob's shared secret K<sub>B</sub>:</strong> <span class="result-mono">${secretHex(sharedSecret)}</span></p>`
          : `<p class="inline-warn" id="decode-failed-note" role="note">⚠ Patterson did <strong>not</strong> decode: the vector below still has a non-zero syndrome, so it is not a codeword. With error weight ${weight} against a correction radius of t = ${code.t} there is no weight-≤${code.t} pattern consistent with the syndrome, and the roots of σ(z) do not identify the full set of flipped positions.</p>
        <p><strong>Vector after subtracting σ's roots — <em>not</em> a codeword:</strong></p>
        ${renderBitVector(trace.corrected, correctedSet)}
        <p><strong>Bits read from the information columns — <em>not</em> the message Alice sent:</strong></p>
        ${renderBitVector(trace.message)}
        <p><strong>Secret Bob would derive from those bits:</strong> <span class="result-mono">${secretHex(sharedSecret)}</span></p>`}
        <p><strong>Result:</strong> <span class="match-badge ${match ? "success" : "fail"}">${
          match
            ? "✓ K_A == K_B"
            : decoded
              ? originalCodeword
                ? "✗ Original codeword recovered, but the error pattern changed — secrets differ"
                : "✗ Decoded to a different codeword — secrets differ"
              : `✗ Beyond the correction radius — error weight ${weight} > t = ${code.t}`
        }<span class="sr-only"> — shared secrets ${match ? "match" : "do not match"}</span></span></p>
      `);
      btnAttack.disabled = false;
      if (keys) {
        const [sender, receiver] = keys;
        aesKeys = { sender, receiver };
        btnEncrypt.disabled = false;
        setStatus("Decapsulation succeeded. Shared secrets match.");
      } else {
        btnEncrypt.disabled = true;
        setStatus(
          decoded
            ? originalCodeword
              ? "Patterson recovered the original codeword. The error pattern changed, so the shared secrets differ."
              : `Patterson decoded, but to a different codeword — the shared secrets differ (error weight ${weight}).`
            : `Patterson did not decode: error weight ${weight} exceeds the correction radius t = ${code.t}.`
        );
      }
    } catch (err) {
      if (revision !== channelRevision) return;
      // Defensive only. This branch used to claim "Undecodable — more than t
      // errors", but a complete census of all 2^n = 65,536 received vectors found
      // pattersonDecode() throwing 0 times: g(z) is irreducible, so every non-zero
      // syndrome is invertible mod g and the split always terminates. The
      // over-radius case does NOT arrive here — it returns normally with
      // trace.success === false and is handled above. So this must not name a
      // cause it cannot know.
      const reason = err instanceof Error ? err.message : String(err);
      show("out-decap", `
        <p><strong>Result:</strong> <span class="match-badge fail">✗ Decapsulation raised an error</span></p>
        <p>The decoder threw rather than returning a result: <code>${esc(reason)}</code>. This is not the over-radius lesson — that path returns a result that can be unsuccessful or point to another codeword.</p>
      `);
      btnAttack.disabled = false;
      btnEncrypt.disabled = true;
      setStatus("Decapsulation raised an error.");
    } finally {
      if (revision === channelRevision) btnDecap.disabled = false;
    }
  });

  // Step 3: Attacker brute force
  btnAttack.addEventListener("click", () => {
    if (!enc) return;
    setError("");
    setStatus("Running brute-force syndrome decoding…");
    const result = bruteForceSyndromeDecode(code, channel);
    show("out-attack", `
      ${result
        ? `<p><strong>Brute force found:</strong> positions [${result.errorPositions.join(", ")}] after trying <strong>${result.searchSpace.toLocaleString()}</strong> patterns.</p>`
        : `<p><strong>Brute force found no weight-≤${code.t} solution</strong> (consistent with a tampered, undecodable ciphertext).</p>`}
    `);
    setStatus("Attacker comparison complete.");
  });

  // Step 4a: Encrypt
  btnEncrypt.addEventListener("click", async () => {
    clearMessageResult();
    const revision = messageRevision;
    btnEncrypt.disabled = true;
    setError("");
    const msg = q<HTMLTextAreaElement>("aes-message")?.value ?? "";
    if (!aesKeys) { setError("No AES key derived — decapsulate successfully first."); return; }
    setStatus("Encrypting with AES-256-GCM…");
    try {
      const sealed = await encryptMessage(aesKeys.sender, msg);
      if (revision !== messageRevision) return;
      encryptedData = sealed;
      const payloadLength = sealed.ciphertext.length - AES_GCM_TAG_BYTES;
      const payloadPreview = sealed.ciphertext.subarray(0, Math.min(64, payloadLength));
      const tag = sealed.ciphertext.subarray(payloadLength);
      const isPreview = payloadLength > payloadPreview.length;
      const previewLabel = isPreview ? `, first ${payloadPreview.length} shown` : "";
      show("out-aes", `
        <p><strong>AES-256-GCM IV (${sealed.iv.length} bytes):</strong> <span class="result-mono">${toHex(sealed.iv)}</span></p>
        <p><strong>Encrypted payload (${payloadLength} ${payloadLength === 1 ? "byte" : "bytes"}${previewLabel}):</strong> <span class="result-mono">${payloadLength === 0 ? "empty" : toHex(payloadPreview)}${isPreview ? "…" : ""}</span></p>
        <p><strong>Authentication tag (${tag.length} bytes):</strong> <span class="result-mono">${toHex(tag)}</span></p>
        <p><strong>Web Crypto output length:</strong> ${sealed.ciphertext.length} bytes including the tag</p>
        <div id="aes-decrypted"></div>
      `);
      btnDecrypt.disabled = false;
      setStatus("Encrypted. Click Decrypt to verify the round-trip.");
    } catch (err) {
      if (revision === messageRevision) setError(err instanceof Error ? err.message : "Encryption failed");
    } finally {
      if (revision === messageRevision) btnEncrypt.disabled = false;
    }
  });

  // Step 4b: Decrypt
  btnDecrypt.addEventListener("click", async () => {
    const revision = messageRevision;
    btnDecrypt.disabled = true;
    setError("");
    if (!aesKeys || !encryptedData) { setError("Encrypt a message first."); return; }
    clearOut("aes-decrypted");
    setStatus("Decrypting…");
    try {
      const plaintext = await decryptMessage(aesKeys.receiver, encryptedData.iv, encryptedData.ciphertext);
      if (revision !== messageRevision) return;
      const outEl = q<HTMLDivElement>("aes-decrypted");
      if (outEl) {
        const p = document.createElement("p");
        const strong = document.createElement("strong");
        strong.textContent = plaintext.length === 0 ? "Decrypted empty message (0 UTF-8 bytes)." : "Decrypted: ";
        const span = document.createElement("span");
        span.textContent = plaintext; // user-originated text — set safely
        p.appendChild(strong);
        p.appendChild(span);
        outEl.appendChild(p);
      }
      if (plaintext === q<HTMLTextAreaElement>("aes-message")?.value) {
        setStatus("Decryption successful. Full KEM + DEM round-trip complete.");
      } else {
        setError("The ciphertext authenticated, but the decoded text differs from the input.");
        setStatus("Text comparison failed.");
      }
    } catch (err) {
      if (revision === messageRevision) {
        setError(err instanceof Error ? err.message : "Decryption failed");
        setStatus("Decryption did not complete.");
      }
    } finally {
      if (revision === messageRevision) btnDecrypt.disabled = false;
    }
  });
}

/* ======================================================================
   Entry Point
   ====================================================================== */

export async function initUi(root: HTMLElement): Promise<void> {
  const code = buildToyGoppaCode();
  const scrambled = scrambleGenerator(code);
  root.innerHTML = buildPage(code, scrambled);

  initScrambleView(code, scrambled);
  initPanel3(code);
  await initPanel2(CLASSIC_MCELIECE_PARAMS[0]); // mceliece348864 hex dump
}
