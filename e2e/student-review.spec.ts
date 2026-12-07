import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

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
  await summary.focus();
  await summary.press('Enter');
  await expect(view.locator('details pre')).toBeVisible();
  expect(readRows(await view.locator('details pre').innerText())).toEqual(generator);
  const rowMix = page.locator('#scramble-mixed');
  await rowMix.press('Enter');
  await expect(rowMix).toHaveAttribute('aria-pressed', 'true');
  await expect(rowMix).toHaveCSS('transition-duration', '0s');
  await expect(view.locator('details pre')).toBeVisible();
  expect(readRows(await view.locator('details pre').innerText())).not.toEqual(generator);
  await view.locator('#scramble-bob').press('Enter');
  await expect(view.locator('details pre')).toBeVisible();
  expect(readRows(await view.locator('details pre').innerText())).toEqual(generator);
  await summary.press('Enter');
  await view.locator('#scramble-mixed').press('Enter');
  await expect(view.locator('details pre')).toBeHidden();
  const result = await new AxeBuilder({ page }).include('#panel-1')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});
