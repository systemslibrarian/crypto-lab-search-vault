import { expect, test } from '@playwright/test';
import {
  boot,
  driveAllStates,
  expectBaselineNotStale,
  NARROW,
  reportCollected,
  watchPageErrors,
} from './gate';

/**
 * WCAG A/AA regression gate.
 *
 * The lab is driven along everything it teaches: the arrival state, where
 * result regions are prompts and dependent controls ship disabled; the skip link
 * focused; the intro glossary opened through its summary; the index build
 * STEPPED, so the pending value rows and the accent-tinted row landing in the
 * server's store are both measured, then completed to the INDEXED verdict, then
 * reset by changing keyword; all three search outcomes — answered-and-observed,
 * no-match, and the empty query; the whole keyword set queried once, then a
 * skewed realistic round; the three leakage views including the SVG overlap
 * graph and both heatmaps; the attack run with exact background knowledge and
 * again with it degraded to 150% error, which is the only route to "held" rows
 * beside "recovered" ones; the challenge board guessed, checked, machine-scored
 * and cleared; 50 real searches timed; and finally the teardown cascade, where
 * clearing the server's log re-renders four other exhibits back to their
 * prompts; plus the PEKS arrival, build, query, repeat, recovered-keyword,
 * bounded-miss, and zero-guess states; plus the OXT arrival, valid conjunction,
 * reversed operands, rejected grammar, and controlled-trace states; plus fuzzy
 * threshold-one recovery, threshold-two false-positive filtering, threshold-zero
 * control, retired evidence, and pre-transmission rejection; plus the MUSE
 * role refusals, keyword-access-pattern propagation, split-trust transcript,
 * and explicit QM/DH collusion boundary; plus the Python Challenge after a
 * finished batch and after an error. Every state is
 * scanned in the supported dark theme at desktop and phone width.
 *
 * See `gate.ts` for why nothing is injected into the page, why no `<details>` is
 * opened from script, why the theme is seeded rather than toggled, why the lab's
 * defaults are asserted rather than assumed, and why `violations` is not the
 * whole oracle — including what `border-contrast.spec.ts` was actually
 * measuring.
 */

for (const theme of ['dark'] as const) {
  test(`no WCAG A/AA violations in ${theme} theme`, async ({ page }) => {
    test.setTimeout(900_000);
    const errors = watchPageErrors(page);
    await boot(page, theme);
    await driveAllStates(page, theme);
    expect(errors, errors.join('\n')).toEqual([]);
    expectBaselineNotStale();
    reportCollected();
  });

  test(`no WCAG A/AA violations in ${theme} theme at 380px`, async ({ page }) => {
    test.setTimeout(900_000);
    const errors = watchPageErrors(page);
    await page.setViewportSize(NARROW);
    await boot(page, theme);
    await driveAllStates(page, `${theme} @380px`);
    expect(errors, errors.join('\n')).toEqual([]);
    expectBaselineNotStale();
    reportCollected();
  });
}
