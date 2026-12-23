import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const [width, fontSize] of [[390, 16], [800, 32]] as const) {
  test(`the comparison jump focuses the current exhibit at ${width}px with ${fontSize}px text`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await page.goto('.');
    const strip = page.getByRole('navigation', { name: 'Exhibits', exact: true });
    const link = strip.getByRole('link', { name: 'SSE, ORAM, FHE' });
    const panel = page.locator('#exhibit-6');
    await expect(panel.getByRole('heading', { level: 2 })).toBeAttached();
    await page.addStyleTag({ content: `html { font-size: ${fontSize}px; }` });

    await link.focus();
    await page.keyboard.press('Enter');

    await expect(page).toHaveURL(/#exhibit-6$/);
    await expect(panel.getByRole('heading', { level: 2 })).toBeInViewport();
    await expect(link).toHaveAttribute('aria-current', 'true');
    await expect(strip.locator('[aria-current="true"]')).toHaveCount(1);
    await expect(panel).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(panel.locator('#compare-measure')).toBeFocused();
    const scan = await new AxeBuilder({ page }).include('.exhibit-strip')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
  });
}
