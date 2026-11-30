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

  await page.locator('#btn-encap').click();
  await expect(page.locator('#ct-weight')).toHaveText('2');
  await page.locator('#btn-decap').click();
  await expect(page.locator('#out-decap')).toContainText('K_A == K_B');
  const result = await new AxeBuilder({ page })
    .include('#toy-kem-boundary').include('#implementation-boundary')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});
