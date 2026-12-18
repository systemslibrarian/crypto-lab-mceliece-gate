import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('student review: research cost models account for the same computation', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const note = page.locator('#research-cost-model');
  await expect(note).toContainText('same estimated computation');
  await expect(note).toContainText('28–30 in the base-2 exponent');
  await expect(note).toContainText('charge for memory differently');
  await expect(note).toContainText('For mceliece348864, the estimated gap below its targeted NIST level is comparable to the spread between models');
  await expect(note).toContainText('For the four larger submitted sets, every model leaves the estimate far below the targeted level');
  await expect(note).toContainText('Both conclusions depend on the full-size assumptions');
  await expect(note).toContainText('measures only its toy calculation');
  const { violations } = await new AxeBuilder({ page })
    .include('#research-cost-model')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(violations).toEqual([]);
});

test('student review: the toy search count is scoped to the comparison', async ({ page }) => {
  await page.goto('./');
  const panel = page.locator('#panel-3');
  await expect(panel).toContainText('Its pattern count describes the classroom search space.');
  await expect(panel).toContainText('Other decoding and structural methods can have different costs.');
  await expect(panel.locator('#decoding-cost-scope')).toContainText('137 possible patterns');
});

test('student review: an empty AES payload has a tag and retry retires the old result', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.locator('#btn-encap').press('Enter');
  const decapsulate = page.locator('#btn-decap');
  await expect(decapsulate).toBeEnabled();
  await decapsulate.press('Enter');
  await page.locator('#aes-message').fill('');
  const encrypt = page.locator('#btn-encrypt');
  const decrypt = page.locator('#btn-decrypt');
  const output = page.locator('#out-aes');
  await expect(encrypt).toBeEnabled();
  await encrypt.press('Enter');
  await expect(output).toContainText('Encrypted payload (0 bytes): empty');
  await expect(output).toContainText('Authentication tag (16 bytes)');
  await expect(output).toContainText('Web Crypto output length: 16 bytes including the tag');
  await decrypt.press('Enter');
  await expect(output).toContainText('Decrypted empty message (0 UTF-8 bytes).');
  await page.evaluate(() => {
    const original = crypto.subtle.decrypt;
    crypto.subtle.decrypt = async () => {
      crypto.subtle.decrypt = original;
      throw new Error('Classroom decryption failed');
    };
  });
  await decrypt.press('Enter');
  await expect(page.getByText('Classroom decryption failed', { exact: true })).toBeVisible();
  await expect(output).not.toContainText('Decrypted empty message');
  await expect(output).toContainText('Authentication tag (16 bytes)');
  await decrypt.press('Enter');
  await expect(output.getByText('Decrypted empty message (0 UTF-8 bytes).', { exact: true })).toHaveCount(1);
  const result = await new AxeBuilder({ page }).include('#step-aes')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('student review: AES wrap uses both parties and distinguishes the payload, tag and IV', async ({ page }) => {
  await page.addInitScript(() => {
    const subtle = crypto.subtle;
    const encrypt = subtle.encrypt.bind(subtle);
    const decrypt = subtle.decrypt.bind(subtle);
    let sender: CryptoKey | undefined;
    subtle.encrypt = (algorithm, key, data) => {
      sender = key;
      return encrypt(algorithm, key, data);
    };
    subtle.decrypt = (algorithm, key, data) => {
      document.body.dataset.distinctAesKeys = String(sender !== undefined && sender !== key);
      return decrypt(algorithm, key, data);
    };
  });
  await page.goto('./');
  const open = page.locator('#btn-decrypt');
  await expect(open).toBeDisabled();
  await page.locator('#btn-encap').press('Enter');
  const decapsulate = page.locator('#btn-decap');
  await expect(decapsulate).toBeEnabled();
  await decapsulate.press('Enter');
  const message = page.locator('#aes-message');
  const encrypt = page.locator('#btn-encrypt');
  await expect(encrypt).toBeEnabled();
  await message.fill('Café 🔐');
  await encrypt.press('Enter');
  const out = page.locator('#out-aes');
  await expect(out.getByText('Encrypted payload (10 bytes):', { exact: true })).toBeVisible();
  await expect(out.getByText('Authentication tag (16 bytes):', { exact: true })).toBeVisible();
  await expect(out.getByText('AES-256-GCM IV (12 bytes):', { exact: true })).toBeVisible();
  await expect(out).toContainText('Web Crypto output length: 26 bytes including the tag');
  await open.press('Enter');
  await expect(out).toContainText('Decrypted: Café 🔐');
  await expect(page.locator('body')).toHaveAttribute('data-distinct-aes-keys', 'true');
  await message.fill('A');
  await expect(out).toBeEmpty();
  await expect(open).toBeDisabled();
  await encrypt.press('Enter');
  await expect(out).toContainText('Encrypted payload (1 byte)');
  await expect(out).toContainText('Web Crypto output length: 17 bytes including the tag');
  const result = await new AxeBuilder({ page }).include('#step-aes')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('student review: long AES payload labels exactly how many bytes are shown', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.locator('#btn-encap').press('Enter');
  const decapsulate = page.locator('#btn-decap');
  await expect(decapsulate).toBeEnabled();
  await decapsulate.press('Enter');
  const encrypt = page.locator('#btn-encrypt');
  await expect(encrypt).toBeEnabled();
  const input = page.locator('#aes-message');
  const out = page.locator('#out-aes');
  const open = page.locator('#btn-decrypt');
  await input.fill('x'.repeat(64));
  await encrypt.press('Enter');
  const full = out.locator('p').filter({ hasText: 'Encrypted payload (64 bytes):' });
  await expect(full.locator('.result-mono')).toHaveText(/^[0-9a-f]{128}$/);
  await expect(out).toContainText('80 bytes including the tag');

  const longer = 'x'.repeat(63) + 'é';
  await input.fill(longer);
  await expect(out).toBeEmpty();
  await expect(open).toBeDisabled();
  await encrypt.press('Enter');
  const preview = out.locator('p').filter({ hasText: 'Encrypted payload (65 bytes, first 64 shown):' });
  await expect(preview.locator('.result-mono')).toHaveText(/^[0-9a-f]{128}…$/);
  await expect(out).toContainText('Authentication tag (16 bytes)');
  await expect(out).toContainText('81 bytes including the tag');
  await open.press('Enter');
  await expect(out.locator('#aes-decrypted span')).toHaveText(longer);
  const result = await new AxeBuilder({ page }).include('#step-aes')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('student review: toy public key, ciphertext, and leakage boundaries', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await expect(page.locator('#panel-1')).toContainText('1978-style teaching construction');
  await expect(page.locator('#panel-1')).toContainText('non-identity block T');
  await expect(page.locator('#toy-kem-boundary')).toContainText('transmits a syndrome');
  await expect(page.locator('#implementation-boundary')).toContainText('physical leakage');
  await expect(page.locator('#implementation-boundary')).toContainText('specific unprotected Berlekamp–Massey implementations');

  const costs = page.locator('#decoding-cost-scope');
  await expect(costs).toContainText('137 possible patterns of weight at most 2');
  await expect(costs).toContainText('exactly 64 errors in 3,488 positions');
  await expect(costs.locator('sup')).toHaveText('456');
  await expect(costs).toContainText('no operation count or runtime for a full-size decoder');
  await expect(page.locator('#out-attack')).toBeEmpty();

  await page.locator('#btn-encap').click();
  await expect(page.locator('#ct-weight')).toHaveText('2');
  await page.locator('#btn-decap').click();
  await expect(page.locator('#out-decap')).toContainText('K_A == K_B');
  const result = await new AxeBuilder({ page })
    .include('#toy-kem-boundary').include('#implementation-boundary').include('#decoding-cost-scope')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('student review: hardware decoder evidence is scoped to its core and parameter set', async ({ page }) => {
  await page.goto('.');
  const boundary = page.locator('#implementation-boundary');
  await expect(boundary).toContainText('Patterson trace is intentionally visible and variable-time');
  await expect(boundary).toContainText('inversionless Berlekamp–Massey in a constant-time hardware decoding core for mceliece6960119');
  await expect(boundary).toContainText('Full decapsulation also needs plaintext checks and SHAKE256');
  await expect(boundary).toContainText('Timing behavior and physical leakage such as power need separate evaluation');
  await expect(boundary.getByRole('link', { name: 'Fallnich et al., §§2.2.1–2.3' }))
    .toHaveAttribute('href', 'https://doi.org/10.46586/tches.v2024.i2.403-425');
  const { violations } = await new AxeBuilder({ page })
    .include('#implementation-boundary')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(violations).toEqual([]);
});

test('student review: the syndrome trace starts from the received bits', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const scope = page.getByRole('region', { name: 'What is real in this demo' });
  await expect(scope).toContainText('classroom encapsulation sends a noisy codeword');
  await expect(scope).toContainText('submitted Classic McEliece KEM sends a syndrome');
  await page.locator('#btn-encap').press('Enter');
  await page.locator('#btn-decap').press('Enter');
  const trace = page.locator('#out-decap');
  await expect(trace).toContainText('positions i with received bit rᵢ = 1');
  const explanation = trace.locator('details summary').first();
  await explanation.press('Enter');
  await expect(trace.getByText(/Bob sums over the 1 bits/)).toBeVisible();
  await expect(trace).toContainText('this sum equals the syndrome of the unknown error pattern');
  const result = await new AxeBuilder({ page }).include('.why-matters').include('#out-decap')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('student review: a zero syndrome proves code membership and every matrix has readable rows', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');

  await expect(page.locator('.primer')).toContainText('it could be a different codeword');
  await expect(page.locator('#panel-1')).toContainText('A distinguisher alone gives no decoder');
  await expect(page.locator('#scramble-view')).toContainText('equivalent code with the same distance');

  const matrices = page.locator('.matrix-card pre');
  await expect(matrices).toHaveCount(3);
  await expect(page.locator('.matrix-card pre[aria-hidden]')).toHaveCount(0);
  const readRows = (matrix: string) =>
    matrix.trim().split('\n').map((row) => row.split(/\s+/).map(Number));
  const parity = readRows(await matrices.nth(1).innerText());
  const generator = readRows(await matrices.nth(2).innerText());
  const syndrome = (word: number[]) =>
    parity.map((row) => row.reduce((bit, entry, column) => bit ^ (entry & word[column]), 0));

  const zero = Array<number>(16).fill(0);
  const cleanCodeword = generator[0];
  expect(cleanCodeword.some((bit) => bit === 1)).toBe(true);
  expect(syndrome(zero)).toEqual(syndrome(cleanCodeword));
  expect(syndrome(cleanCodeword)).toEqual(Array<number>(8).fill(0));
  expect(syndrome([1, ...zero.slice(1)])).toContain(1);

  const view = page.locator('#scramble-view');
  const summary = view.getByText('Read matrix rows as text');
  expect(generator.map((row) => row.slice(8))).toEqual(
    Array.from({ length: 8 }, (_, row) => Array.from({ length: 8 }, (_, col) => Number(row === col)))
  );
  await summary.focus();
  await summary.press('Enter');
  await expect(view.locator('details pre')).toBeVisible();
  expect(readRows(await view.locator('details pre').innerText())).toEqual(generator);
  await expect(view.locator('#scramble-caption')).toContainText('The rightmost 8 columns form an identity matrix');
  const rowMix = page.locator('#scramble-mixed');
  await rowMix.press('Enter');
  await expect(rowMix).toHaveAttribute('aria-pressed', 'true');
  await expect(rowMix).toHaveCSS('transition-duration', '0s');
  await expect(view.locator('details pre')).toBeVisible();
  const mixed = readRows(await view.locator('details pre').innerText());
  expect(mixed).not.toEqual(generator);
  const codewords = (rows: number[][]) => {
    const packed = rows.map(row => row.reduce((word, bit, i) => word | (bit << i), 0));
    return new Set(Array.from({ length: 2 ** rows.length }, (_, choice) =>
      packed.reduce((word, row, i) => word ^ ((choice & (1 << i)) ? row : 0), 0)));
  };
  expect(codewords(generator).size).toBe(256);
  expect(codewords(mixed)).toEqual(codewords(generator));
  await view.locator('#scramble-bob').press('Enter');
  await expect(view.locator('details pre')).toBeVisible();
  expect(readRows(await view.locator('details pre').innerText())).toEqual(generator);
  await expect(view.locator('#scramble-caption')).toContainText('The rightmost 8 columns form an identity matrix');
  await summary.press('Enter');
  await view.locator('#scramble-mixed').press('Enter');
  await expect(view.locator('details pre')).toBeHidden();
  const result = await new AxeBuilder({ page }).include('#panel-1')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('student review: the fixed-seed matrix example repeats after reload', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const view = page.locator('#scramble-view');
  await expect(view).toContainText('uses a fixed teaching seed');
  await expect(view).toContainText('Reloading repeats the same matrices');
  const readPublicMatrix = async () => {
    await view.locator('#scramble-atk').press('Enter');
    await view.locator('summary').press('Enter');
    return view.locator('pre').innerText();
  };
  const first = await readPublicMatrix();
  expect(first.trim().split('\n')).toHaveLength(8);
  await page.reload();
  expect(await readPublicMatrix()).toBe(first);
});

test('student review: encapsulation keeps focus and accepts one request while pending', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (algorithm, data) => {
      const calls = Number(document.body.dataset.digestCalls ?? 0) + 1;
      document.body.dataset.digestCalls = String(calls);
      if (calls === 1) {
        await new Promise<void>((resolve) => {
          document.addEventListener('finish-first-digest', () => resolve(), { once: true });
        });
        throw new Error('Classroom digest failed');
      }
      return digest(algorithm, data);
    };
  });
  const encapsulate = page.getByRole('button', { name: 'Encapsulate: run encapsulation' });
  const status = page.locator('#aria-live-status');
  await encapsulate.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-digest-calls', '1');
  await expect(status).toHaveText('Encapsulating…');
  await expect(encapsulate).toBeFocused();
  await expect(encapsulate).toHaveAttribute('aria-busy', 'true');
  await page.keyboard.press('Space');
  await expect(page.locator('body')).toHaveAttribute('data-digest-calls', '1');
  await expect(page.locator('#out-encap')).toBeEmpty();
  await page.evaluate(() => document.dispatchEvent(new Event('finish-first-digest')));
  await expect(page.locator('#error-status')).toHaveText('Classroom digest failed');
  // The only route that raises #error-status from the page is a real failure
  // like this one (d6ef5d0 made an empty message encrypt), so the alert's own
  // styling is scanned here, at the moment it is showing, at phone width.
  const errorStatus = page.locator('#error-status');
  await expect(errorStatus).toBeVisible();
  await expect(errorStatus).toHaveAttribute('role', 'alert');
  await page.waitForFunction(() =>
    document.getAnimations().every((a) => a.playState === 'finished' || a.playState === 'idle'));
  const alertScan = await new AxeBuilder({ page }).include('#error-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(alertScan.violations).toEqual([]);
  expect(alertScan.passes.some((rule) => rule.id === 'color-contrast')).toBe(true);
  await expect(status).toHaveText('Encapsulation did not complete.');
  await expect(encapsulate).toBeFocused();
  await expect(encapsulate).toBeEnabled();
  await page.keyboard.press('Enter');
  await expect(page.locator('#ct-weight')).toHaveText('2');
  await expect(encapsulate).toBeFocused();
  await expect(page.locator('body')).toHaveAttribute('data-digest-calls', '2');

  // .btn fades opacity over 0.2s; a button just re-enabled measures a blended
  // mid-fade colour (3.95:1 here) that no reader sees. Scan the settled page.
  await page.waitForFunction(() =>
    document.getAnimations().every((a) => a.playState === 'finished' || a.playState === 'idle'));
  const result = await new AxeBuilder({ page }).include('#step-encap')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('student review: distinguishes all-post-quantum and traditional hybrids', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');

  const panel = page.locator('#panel-4');
  const hybrid = panel.getByRole('listitem').filter({ hasText: 'Hybrid key-establishment designs' });
  await expect(hybrid).toContainText('Classic McEliece plus ML-KEM combines two post-quantum components');
  await expect(hybrid).toContainText('includes a traditional component, such as elliptic-curve Diffie–Hellman');
  await expect(hybrid).toContainText('Both designs require a combiner');
  await expect(hybrid).toContainText('avoid for new applications (BSI)');
  await expect(panel.getByRole('link', { name: 'RFC 9794 §3' }))
    .toHaveAttribute('href', 'https://www.rfc-editor.org/rfc/rfc9794.html#section-3');
  const { violations } = await new AxeBuilder({ page }).include('#panel-4')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});
