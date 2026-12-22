import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('a rejected fuzzy word receives focus and describes the error', async ({ page }) => {
  await page.goto('.');
  const word = page.getByRole('textbox', { name: 'Search word', exact: true });
  const run = page.getByRole('button', { name: 'Run exact and fuzzy search', exact: true });
  const result = page.getByRole('status', { name: 'Fuzzy search comparison result' });

  await word.fill('a1');
  await run.press('Enter');
  await expect(result).toContainText('QUERY REJECTED BEFORE TRANSMISSION');
  await expect(word).toBeFocused();
  await expect(word).toHaveAttribute('aria-invalid', 'true');
  await expect(word).toHaveAccessibleDescription(/accepts 3–12 ASCII letters.*Use ASCII letters a–z only/);
  await expect(result.locator('table')).toHaveCount(0);

  await page.getByLabel('Edit threshold').selectOption('2');
  await expect(word).toHaveAttribute('aria-invalid', 'true');
  await expect(word).toHaveAccessibleDescription(/Use ASCII letters a–z only/);

  await word.fill('ab');
  await expect(word).toHaveAttribute('aria-invalid', 'true');
  await expect(word).toHaveAccessibleDescription(/Use a word from 3 through 12 letters/);
  await expect(word).not.toHaveAccessibleDescription(/Use ASCII letters a–z only/);
  await expect(result.locator('table')).toHaveCount(0);

  const scan = await new AxeBuilder({ page })
    .include('#fuzzy-query')
    .include('#fuzzy-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(scan.violations).toEqual([]);

  await word.fill(' Audit ');
  await expect(word).not.toHaveAttribute('aria-invalid', 'true');
  await expect(word).toHaveAccessibleDescription(/accepts 3–12 ASCII letters/);
  await expect(word).not.toHaveAccessibleDescription(/Use ASCII letters a–z only/);
  await expect(result).toContainText('Input changed; run the displayed word');
});

test('a retired fuzzy comparison announces when retry is available', async ({ page }) => {
  await page.goto('.');
  const word = page.getByRole('textbox', { name: 'Search word', exact: true });
  const run = page.getByRole('button', { name: 'Run exact and fuzzy search', exact: true });
  const result = page.getByRole('status', { name: 'Fuzzy search comparison result' });
  await expect(run).toBeEnabled();
  // Interrupt the first cryptographic operation before it can send a query.
  await page.evaluate(() => {
    Object.defineProperty(crypto.subtle, 'sign', {
      configurable: true,
      value: () => new Promise<ArrayBuffer>((_, reject) => {
        document.addEventListener('finish-retired-comparison', () => {
          reject(new Error('Test stopped the comparison before transmission'));
        }, { once: true });
        document.documentElement.dataset.fuzzySignPaused = 'true';
      }),
    });
  });

  await word.fill('audit');
  await run.press('Enter');
  await expect(page.locator('html')).toHaveAttribute('data-fuzzy-sign-paused', 'true');
  await word.fill('a1');
  await expect(run).toBeDisabled();
  await expect(result).toContainText('wait for it to finish');
  await page.evaluate(() => document.dispatchEvent(new Event('finish-retired-comparison')));
  await expect(run).toBeEnabled();
  await expect(result).toContainText('The earlier comparison finished');
  await expect(result).toContainText('Run the displayed word and threshold');
  await expect(result).not.toContainText('wait for it to finish');
  await expect(result.locator('table')).toHaveCount(0);
  await expect(word).toBeFocused();

  await run.press('Enter');
  await expect(result).toContainText('QUERY REJECTED BEFORE TRANSMISSION');
  await expect(word).toBeFocused();
  await expect(result.locator('table')).toHaveCount(0);
});
