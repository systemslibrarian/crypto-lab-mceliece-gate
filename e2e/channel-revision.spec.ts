import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('an old decode does not unlock encryption for an edited ciphertext', async ({ page }) => {
  await page.goto('.');
  await page.locator('#btn-encap').click();
  const decap = page.locator('#btn-decap');
  const encrypt = page.locator('#btn-encrypt');
  await expect(decap).toBeEnabled();

  await page.evaluate(() => {
    const cryptoDigest = crypto.subtle.digest.bind(crypto.subtle);
    let resume = () => {};
    const pause = new Promise<void>((resolve) => { resume = resolve; });
    const button = document.createElement('button');
    button.id = 'finish-classroom-digest';
    button.addEventListener('click', resume);
    crypto.subtle.digest = async (...args) => {
      crypto.subtle.digest = cryptoDigest;
      document.body.append(button);
      await pause;
      return cryptoDigest(...args);
    };
  });

  await decap.click();
  await expect(page.locator('#finish-classroom-digest')).toBeAttached();
  await page.locator('#out-encap button[data-bit]').first().click();
  await page.locator('#finish-classroom-digest').evaluate((button: HTMLElement) => {
    button.click();
    button.remove();
  });

  // A browser task scheduled after the digest resolves confirms the old
  // computation left no result before the learner starts a fresh session.
  await page.evaluate(async () => {
    await crypto.subtle.digest('SHA-256', new Uint8Array([7]));
    await new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
  });
  await expect.soft(page.locator('#out-decap')).toBeEmpty({ timeout: 1000 });
  await expect.soft(encrypt).toBeDisabled({ timeout: 1000 });
  await page.locator('#btn-encap').click();
  await decap.click();
  await expect(encrypt).toBeEnabled();
  await expect(page.locator('#aria-live-status')).toContainText('Shared secrets match');
  const axe = await new AxeBuilder({ page }).include('#out-decap')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations.map(({ id }) => id)).toEqual([]);
});
