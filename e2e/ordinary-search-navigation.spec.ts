import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('keyboard exhibit navigation focuses the build and ordinary search lessons', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  const strip = page.getByRole('navigation', { name: 'Exhibits', exact: true });
  for (const { name, index, field } of [
    { name: 'Build the encrypted index', index: 1, field: '#build-keyword' },
    { name: 'Search it', index: 2, field: '#search-input' },
  ]) {
    const panel = page.locator(`#exhibit-${index}`);
    await expect(panel.getByRole('heading', { level: 2 })).toBeAttached();
    const link = strip.getByRole('link', { name, exact: true });
    await link.press('Enter');
    await expect(page).toHaveURL(new RegExp(`#exhibit-${index}$`));
    await expect(panel).toBeFocused({ timeout: 2000 });
    await expect(link).toHaveAttribute('aria-current', 'true');
    await page.keyboard.press('Tab');
    await expect(panel.locator(field)).toBeFocused();
  }
  const outcome = page.getByRole('status', { name: 'Search outcome' });
  await page.getByLabel('Keyword to search').fill('audit');
  await page.locator('#search-run').press('Enter');
  await expect(outcome).toContainText('The server returned 6 documents');
  await expect(outcome).toContainText('d02, d06, d14, d19, d21, d22');
  await page.getByLabel('Keyword to search').fill('patent');
  await expect(outcome).not.toContainText('The server returned 6 documents');
  const scan = await new AxeBuilder({ page }).include('#exhibit-2').include('.exhibit-strip')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
