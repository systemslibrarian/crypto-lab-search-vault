import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('ordinary setup failure is announced and keyboard retry opens Search Vault', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    const encrypt = SubtleCrypto.prototype.encrypt;
    let failOnce = true;
    SubtleCrypto.prototype.encrypt = async function (...args: Parameters<SubtleCrypto['encrypt']>) {
      if (failOnce) {
        failOnce = false;
        throw new DOMException('Temporary test interruption', 'OperationError');
      }
      return encrypt.apply(this, args);
    };
  });

  await page.goto('.');
  const startup = page.locator('#vault-startup');
  await expect(startup.getByRole('status')).toHaveText('Search Vault couldn’t start. Try setup again.');
  await expect(page.locator('#search-run')).toHaveCount(0);
  const scan = await new AxeBuilder({ page }).include('#vault-startup')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await startup.getByRole('button', { name: 'Retry setup' }).press('Enter');
  await expect(page.locator('#h-what-is-this')).toBeFocused();
  await expect(startup).toHaveCount(0);
  await page.getByLabel('Keyword to search').fill('audit');
  await page.locator('#search-run').press('Enter');
  await expect(page.getByRole('status', { name: 'Search outcome' })).toContainText('ANSWERED');
  const rows = page.locator('#search-ledger tbody tr');
  await expect(rows).toHaveCount(1);
  await expect(rows.first().locator('td').last()).toHaveText('d02 d06 d14 d19 d21 d22');
});
