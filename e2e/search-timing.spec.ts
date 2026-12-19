import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

async function pauseNextSearch(page: Page): Promise<void> {
  await page.evaluate(() => {
    const sign = crypto.subtle.sign.bind(crypto.subtle);
    crypto.subtle.sign = async (...args) => {
      crypto.subtle.sign = sign;
      document.body.dataset.searchPaused = 'true';
      await new Promise<void>((resolve) => {
        document.addEventListener('resume-timing-test', () => resolve(), { once: true });
      });
      delete document.body.dataset.searchPaused;
      return sign(...args);
    };
  });
}

test('the SSE timer publishes a measurement only for an uninterrupted batch', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const search = page.locator('#search-run');
  const timer = page.locator('#compare-measure');
  const measurement = page.getByRole('status', { name: 'Measured search latency' });
  const outcome = page.getByRole('status', { name: 'Search outcome' });
  const rows = page.locator('#search-ledger tbody tr');
  await page.getByLabel('Keyword to search').fill('audit');

  await pauseNextSearch(page);
  await search.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-search-paused', 'true');
  await timer.press('Enter');
  await expect(measurement).toContainText('Another search is running');
  await page.evaluate(() => document.dispatchEvent(new Event('resume-timing-test')));
  await expect(outcome).toContainText('ANSWERED');
  await expect(rows).toHaveCount(1);

  await pauseNextSearch(page);
  await timer.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-search-paused', 'true');
  await search.press('Enter');
  await expect(rows).toHaveCount(2);
  await expect(timer).toHaveAttribute('aria-busy', 'true');
  await page.evaluate(() => document.dispatchEvent(new Event('resume-timing-test')));
  await expect(measurement).toContainText('Another search overlapped this batch');
  await expect(measurement).not.toContainText('MS PER SEARCH');
  await expect(rows).toHaveCount(52);

  await page.locator('#search-clear').press('Enter');
  await expect(measurement).toContainText('The server log was cleared');
  await timer.press('Enter');
  await expect(measurement).toContainText('MS PER SEARCH');
  await expect(rows).toHaveCount(50);
  await expect(timer).toBeFocused();
  const scan = await new AxeBuilder({ page })
    .include('#compare-measure').include('#compare-measurement')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('an ordinary answer check invalidates an overlapping timing batch', async ({ page }) => {
  await page.goto('.');
  const timer = page.locator('#compare-measure');
  const measurement = page.getByRole('status', { name: 'Measured search latency' });
  const rows = page.locator('#search-ledger tbody tr');
  const check = page.locator('#integrity-run');
  const answers = page.locator('#integrity-result');
  await page.getByLabel('Keyword to search').fill('audit');
  await page.locator('#integrity-mode').selectOption('honest');

  await pauseNextSearch(page);
  await check.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-search-paused', 'true');
  await timer.press('Enter');
  await expect(measurement).toContainText('Another search is running');
  await page.evaluate(() => document.dispatchEvent(new Event('resume-timing-test')));
  await expect(answers).toContainText('All 6 returned postings authenticated');
  await expect(rows).toHaveCount(0);

  await pauseNextSearch(page);
  await timer.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-search-paused', 'true');
  await check.press('Enter');
  await expect(answers).toContainText('MATCHES RETAINED SNAPSHOT');
  await expect(rows).toHaveCount(0);
  await page.evaluate(() => document.dispatchEvent(new Event('resume-timing-test')));
  await expect(measurement).toContainText('Another search overlapped this batch');
  await expect(measurement).not.toContainText('MS PER SEARCH');
  await expect(rows).toHaveCount(50);
});
