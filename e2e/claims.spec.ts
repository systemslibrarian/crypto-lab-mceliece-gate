import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { createHash } from 'node:crypto';

test('the ordinary toy digest matches its exact input bytes and preview', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const encoding = page.locator('#toy-secret-encoding');
  await expect(encoding).toContainText('30,720 possible message-and-error pairs');
  await expect(encoding).toContainText('first 8 of 32 digest bytes');
  await expect(page.locator('#btn-decap')).toBeDisabled();
  await page.locator('#btn-encap').press('Enter');
  const output = page.locator('#out-encap');
  const ciphertext = output.locator('.bit-btn');
  await expect(ciphertext).toHaveCount(16);
  const bits = await output.locator('.bit-cell').allTextContents();
  const message = bits.slice(0, 8).reduce((byte, bit, index) => byte | (Number(bit) << index), 0);
  const error = (await ciphertext.evaluateAll(buttons => buttons.map(b => b.getAttribute('aria-pressed') === 'true')))
    .reduce((word, bit, index) => word | (Number(bit) << index), 0);
  const prefix = createHash('sha256').update(Buffer.from([message, error & 255, error >> 8]))
    .digest('hex').slice(0, 16);
  await expect(output).toContainText(prefix);

  await page.locator('#btn-decap').press('Enter');
  const result = page.locator('#out-decap');
  await expect(result).toContainText('K_A == K_B');
  await expect(result).toContainText(prefix);
  await result.locator('.sigma-details summary').press('Enter');
  await expect(result.locator('caption')).toContainText('Zero values mark the flipped positions');
  const scan = await new AxeBuilder({ page }).include('#toy-secret-encoding').include('#out-decap')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await ciphertext.first().press('Enter');
  await expect(result).not.toContainText('K_A == K_B');
  await expect(page.locator('#btn-encrypt')).toBeDisabled();
});

test('key-size prose is derived from named fixed examples', async ({ page }) => {
  await page.goto('.');
  const selectedSet = page.locator('#panel-2 .size-card').filter({ hasText: 'mceliece348864' });
  await expect(selectedSet).toContainText('Submitted Level 1 set, excluded from the June 2026 ISO amendment');
  const comparison = page.locator('#panel-4');
  await expect(comparison).toContainText('Among the parameter sets in this table');
  await expect(comparison).toContainText('This submitted Level 1 set was excluded from the June 2026 ISO amendment');
  const comparedSet = comparison.getByRole('row').filter({ hasText: 'Classic McEliece 348864' });
  await expect(comparedSet.getByRole('cell', { name: '261,120 B', exact: true })).toBeVisible();
  await expect(comparedSet.getByRole('cell', { name: '96 B', exact: true })).toBeVisible();
  const panel = page.locator('#panel-2');
  await expect(panel).toContainText('~221');
  await expect(panel).toContainText('~888');
  await expect(panel).toContainText('2.6 times');
  await expect(panel).toContainText('fixed 100 kB profile-photo example');
  await expect(panel.getByRole('heading', { name: 'How Big Is 255 KiB?' })).toBeVisible();
  const comparisons = panel.getByRole('list', { name: 'Public key size comparisons' });
  await expect(comparisons).toHaveAccessibleDescription(/drawn at a 2% minimum width/);
  const rsa = comparisons.getByRole('listitem').filter({ hasText: 'RSA-2048 public key' });
  const mlKem = comparisons.getByRole('listitem').filter({ hasText: 'ML-KEM-768 public key' });
  await expect(rsa.getByRole('img')).toHaveAccessibleName(
    'Relative size: 0.11% of the largest key shown, drawn at the 2 percent minimum bar width',
  );
  await expect(mlKem.getByRole('img')).toHaveAccessibleName(
    'Relative size: 0.45% of the largest key shown, drawn at the 2 percent minimum bar width',
  );
  const photo = comparisons.getByRole('listitem').filter({ hasText: 'Illustrative profile photo' });
  await expect(photo.getByRole('img')).toHaveAccessibleName('Relative size: 38% of the largest key shown');
  await expect(panel).toContainText('8,192 simulated bytes (8 KiB) out of 261,120 (255 KiB)');
  const preview = panel.getByRole('textbox', { name: 'Simulated public-key preview, 8192 bytes' });
  await expect(preview).not.toHaveValue('Generating…');
  const byteGroups = (await preview.inputValue()).trim().split(/\s+/);
  expect(byteGroups.every(word => /^[0-9a-f]{2}$/i.test(word))).toBe(true);
  expect(byteGroups).toHaveLength(8192);
  await expect(page.getByRole('status').filter({ hasText: 'Simulated preview ready.' })).toBeAttached();
  const scan = await new AxeBuilder({ page }).include('#panel-2')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await expect(panel).not.toContainText('average webpage');
});

/**
 * Regression: Panel 3's opening paragraph said flatly "An attacker cannot."
 * Step 3 of the same panel, one click away, recovers the error vector by brute
 * force — a complete census says it succeeds on all 30,720 distance-2
 * ciphertexts, i.e. every ordinary encapsulation this demo produces. The page
 * must not assert impossibility where its own exhibit demonstrates success; the
 * claim it can support is about cost at real parameters.
 */
test('the intro does not claim impossibility that step 3 refutes on the same page', async ({ page }) => {
  await page.goto('.');
  const panel = page.locator('#panel-3');
  await expect(panel).not.toContainText('An attacker cannot');

  await page.locator('#btn-encap').click();
  await expect(page.locator('#out-encap .bit-btn')).not.toHaveCount(0);
  await page.locator('#btn-decap').click();
  await expect(page.locator('#out-decap')).toContainText('K_A == K_B');

  // The attacker step must actually succeed at toy size — that is the whole point.
  await page.locator('#btn-attack').click();
  await expect(page.locator('#out-attack')).toContainText('Brute force found');

  // The intro describes the classroom comparison without claiming it is the only method.
  await expect(panel.locator('p').first()).toContainText(
    'Step 3 uses exhaustive search as a comparison for this small code.',
  );

  // The real-parameter figure must be labelled a search space, not a security level.
  // Since ee4ba24 that figure lives in the static #decoding-cost-scope note beside
  // step 3 rather than in the attack output, and says so as "counts possible
  // inputs" that information-set decoding does not enumerate.
  const scope = page.locator('#decoding-cost-scope');
  await expect(scope).toContainText('This counts possible inputs.');
  await expect(scope).toContainText(
    'Generic information-set decoding and conditional structural key-recovery estimates use different models and do not enumerate that entire set.',
  );
});

/**
 * Regression: five of the six KEM bars are under 1% of the largest, were drawn at
 * the 2% minimum width, and announced that floor as the measurement — so
 * ML-KEM-512 (800 B) and HQC-128 (2,249 B) claimed the same size in the chart
 * whose only job is relative scale.
 */
test('key-size bars announce true proportions, not the minimum bar width', async ({ page }) => {
  await page.goto('.');
  const fills = page.locator('.bar-chart .bar-fill');
  const n = await fills.count();
  expect(n).toBeGreaterThan(1);

  const labels: string[] = [];
  for (let i = 0; i < n; i += 1) labels.push((await fills.nth(i).getAttribute('aria-label')) ?? '');

  const sub = labels.filter((l) => !l.startsWith('100%'));
  expect(sub.length, 'the small bars must exist for this to check anything').toBeGreaterThan(1);
  expect(new Set(sub).size, 'distinct key sizes must not announce one figure').toBe(sub.length);
  for (const l of sub) expect(l, 'no sub-1% bar may announce a whole 2%').not.toMatch(/^2% /);
});

test('tamper control guarantees an over-radius state after learner edits', async ({ page }) => {
  await page.goto('.');
  await page.locator('#btn-encap').click();
  await expect(page.locator('#out-encap .bit-btn')).not.toHaveCount(0);

  const errors = page.locator('#out-encap .bit-btn[aria-pressed="true"]');
  while (await errors.count()) await errors.first().click();
  await expect(page.locator('#ct-weight')).toHaveText('0');

  await page.locator('#btn-tamper').click();
  await expect(page.locator('#ct-weight')).toHaveText('3');
  await expect(page.locator('#ct-warn')).toBeVisible();
  await expect(page.locator('#aria-live-status')).toContainText('weight 3 exceeds the correction radius t = 2');
});

test('current BSI guidance qualifies prospective McEliece deployments', async ({ page }) => {
  await page.goto('.');
  const guidance = page.getByTestId('bsi-guidance');
  await expect(guidance).toContainText('October 1, 2026');
  await expect(guidance).toContainText('new developments');
  await expect(guidance).toContainText('no current practical attack');
  await expect(guidance).toContainText('not an ISO withdrawal');
  await expect(page.locator('#panel-4')).not.toContainText('McEliece: viable');
  await expect(page.locator('#panel-4')).toContainText('avoid for new applications (BSI)');
});

test('editing the message retires its ciphertext and any pending decryption', async ({ page }) => {
  await page.goto('.');
  await page.locator('#btn-encap').click();
  await page.locator('#btn-decap').click();
  const input = page.locator('#aes-message');
  const seal = page.locator('#btn-encrypt');
  const open = page.locator('#btn-decrypt');
  const out = page.locator('#out-aes');
  await input.fill('First classroom record');
  await seal.click();
  await open.click();
  await expect(out).toContainText('First classroom record');
  await input.fill('Second classroom record');
  await expect(out).toBeEmpty();
  await expect(open).toBeDisabled();
  await seal.click();
  await open.click();
  await expect(out).toContainText('Second classroom record');

  // Change the input in the same task that starts Web Crypto. Wait for its
  // real result, then check that the old completion did not repaint the page.
  await page.evaluate(async () => {
    const cryptoApi = crypto.subtle;
    const decrypt = cryptoApi.decrypt;
    let finished!: () => void;
    const done = new Promise<void>(resolve => { finished = resolve; });
    cryptoApi.decrypt = async (...args) => {
      try { return await decrypt.apply(cryptoApi, args); }
      finally { setTimeout(finished, 0); }
    };
    try {
      document.querySelector<HTMLButtonElement>('#btn-decrypt')!.click();
      const message = document.querySelector<HTMLTextAreaElement>('#aes-message')!;
      message.value = 'Third classroom record';
      message.dispatchEvent(new Event('input', { bubbles: true }));
      await done;
    } finally {
      cryptoApi.decrypt = decrypt;
    }
  });
  await expect(out).toBeEmpty();
  await expect(open).toBeDisabled();
  await expect(page.locator('#aria-live-status')).toContainText('Message edited');
});

test('the message round trip compares exact Unicode text before reporting success', async ({ page }) => {
  await page.goto('.');
  await page.locator('#btn-encap').click();
  await page.locator('#btn-decap').click();
  const message = page.locator('#aes-message');
  const recovered = page.locator('#out-aes p').filter({ hasText: 'Decrypted:' }).locator('span');
  const status = page.locator('#aria-live-status');
  const text = '\uFEFF  Café 🔐  ';
  await message.fill(text);
  await page.locator('#btn-encrypt').click();
  await page.locator('#btn-decrypt').click();
  await expect(status).toContainText('round-trip complete');
  expect(await recovered.textContent()).toBe(text);

  // TextEncoder replaces an unpaired surrogate with U+FFFD.
  await message.evaluate((field: HTMLTextAreaElement) => {
    field.value = 'x\uD800y';
    field.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await page.locator('#btn-encrypt').click();
  await page.locator('#btn-decrypt').click();
  await expect(status).toHaveText('Text comparison failed.');
  expect(await recovered.textContent()).toBe('x\uFFFDy');
});

test('recovering the original codeword can still give a different secret', async ({ page }) => {
  await page.goto('.');
  await page.locator('#btn-encap').click();
  const errors = page.locator('#out-encap .bit-btn[aria-pressed="true"]');
  await expect(errors).toHaveCount(2);
  while (await errors.count()) await errors.first().click();
  await expect(page.locator('#ct-weight')).toHaveText('0');
  await page.locator('#btn-decap').click();
  const trace = page.locator('#out-decap');
  await expect(trace).toContainText('Zero syndrome: the received vector is already a codeword.');
  await expect(trace).toContainText('The decoder skips inversion, square root and the Euclidean split.');
  await expect(trace).toContainText('The decoder uses the constant locator σ(z) = 1 and flips no bits.');
  await expect(trace.locator('.pstep')).toHaveCount(1);
  await expect(page.locator('#out-decap')).toContainText('Original codeword recovered, but the error pattern changed');
  await expect(page.locator('#out-decap')).toContainText('Recovered message');
  await expect(page.locator('#out-decap')).not.toContainText('different codeword');
  await expect(page.locator('#btn-encrypt')).toBeDisabled();
  const { violations } = await new AxeBuilder({ page }).include('#out-decap')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('a different valid toy codeword is labelled as a candidate', async ({ page }) => {
  await page.addInitScript(() => {
    const random = crypto.getRandomValues.bind(crypto);
    crypto.getRandomValues = (array) => {
      if (array instanceof Uint8Array && array.length === 1) {
        array[0] = 1;
        return array;
      }
      return random(array);
    };
  });
  await page.goto('.');
  await page.locator('#btn-encap').click();
  const bits = page.locator('#out-encap .bit-btn.one');
  await expect(bits.first()).toBeVisible();
  while (await bits.count()) await bits.first().click();
  await expect(page.locator('#ct-weight')).not.toHaveText('0');
  await page.locator('#btn-decap').click();
  const result = page.locator('#out-decap');
  await expect(result).toContainText('Zero syndrome: the received vector is already a codeword.');
  await expect(result).toContainText('Code membership alone cannot identify Alice’s original codeword.');
  await expect(result).toContainText('Decoded to a different codeword');
  await expect(result).toContainText('Message decoded from the different codeword');
  await expect(result).not.toContainText('Recovered message');
  await expect(page.locator('#btn-encrypt')).toBeDisabled();
});

test('history dates name the construction or the submission used as their reference', async ({ page }) => {
  await page.goto('./');
  const table = page.getByRole('table', { name: 'mceliece348864 vs ML-KEM-512 vs BIKE-L1 vs HQC-128' });
  await expect(table.getByRole('columnheader', { name: 'Historical reference' })).toBeVisible();
  await expect(table.getByRole('row').filter({ hasText: 'Classic McEliece' })).toContainText('1978 McEliece PKE proposal');
  await expect(table.getByRole('row').filter({ hasText: 'ML-KEM-512' })).toContainText('2017 NIST submission');
  await expect(page.locator('#panel-4')).toContainText('current cryptanalytic evidence for the specific parameter set');
  await expect(page.locator('#panel-5')).toContainText('1978 McEliece construction was public-key encryption');
  const amendment = page.locator('#panel-5 .timeline-item').filter({ hasText: 'June 2026' });
  await expect(amendment).toContainText('ISO/IEC 18033-2:2006/Amd 2:2026');
  await expect(amendment).toContainText('460896, 6688128, 6960119 and 8192128');
  await expect(amendment).toContainText('348864 set used for the size comparisons is outside its scope');
  await expect(page.getByRole('link', { name: 'Classic McEliece team’s list of ISO/IEC parameter sets' }))
    .toHaveAttribute('href', 'https://classic.mceliece.org/iso.html');
  const milestone = page.locator('#panel-5 .timeline-item').filter({ hasText: 'Hemmert and Wiemers' });
  await expect(milestone).toContainText('August 2026');
  await expect(milestone).toContainText('experiments use smaller parameters');
  await expect(milestone).toContainText('estimates the cost of distinguishing and does not recover private keys');
  const source = page.getByRole('link', { name: /Hemmert and Wiemers/ });
  await expect(source).toHaveAttribute('href', 'https://doi.org/10.1007/978-3-032-35398-6_7');
  const axe = await new AxeBuilder({ page }).include('#panel-5')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);
});

test('the page has its own icon, so the browser does not ask for a missing one', async ({ page }) => {
  await page.goto('.');
  const icon = page.locator('link[rel="icon"]');
  await expect(icon).toHaveCount(1);
  // The icon must also load as a picture: a "#" that is not written as %23 would cut it off.
  const width = await icon.evaluate(async (link: HTMLLinkElement) => {
    const image = new Image();
    image.src = link.href;
    await image.decode();
    return image.naturalWidth;
  });
  expect(width).toBeGreaterThan(0);
});
