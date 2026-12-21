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

  const scan = await new AxeBuilder({ page })
    .include('#fuzzy-query')
    .include('#fuzzy-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(scan.violations).toEqual([]);

  await word.fill('audit');
  await expect(word).not.toHaveAttribute('aria-invalid', 'true');
  await expect(word).toHaveAccessibleDescription(/accepts 3–12 ASCII letters/);
  await expect(word).not.toHaveAccessibleDescription(/Use ASCII letters a–z only/);
  await expect(result).toContainText('Input changed; run the displayed word');
});
