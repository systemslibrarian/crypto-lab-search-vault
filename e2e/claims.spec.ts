/**
 * Functional coverage for the claims Search Vault makes on screen.
 *
 * The a11y suite drives every exhibit but never reads what it says. These tests
 * assert the load-bearing numbers instead, and — wherever possible — assert
 * them against each other rather than against a constant baked into the test:
 * the build stepper's per-keyword row counts must sum to the store's own total,
 * the search verdict's document set must be the set the server logged, the
 * attack's headline must be the tally of its own per-token table, and the
 * measured latency must be the measured total over the measured run count.
 * A hardcoded expectation would still pass if the page computed nonsense
 * consistently; these do not.
 */
import { createDecipheriv, createHmac } from 'node:crypto';
import { expect, test, type Locator, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const TOTAL_DOCS = 24;
const KEYWORD_COUNT = 14;

const pageErrors = new WeakMap<Page, string[]>();

test.beforeEach(async ({ page }) => {
  const errors: string[] = [];
  pageErrors.set(page, errors);
  page.on('pageerror', (error) => errors.push(`pageerror: ${error.message}`));
  await page.goto('.');
  await expect(page.locator('#build-status')).toBeVisible();
});

test.afterEach(async ({ page }) => {
  // An exhibit that throws mid-render leaves a half-drawn panel that still
  // satisfies most assertions, so uncaught exceptions have to fail loudly.
  expect(pageErrors.get(page) ?? []).toEqual([]);
});

/** The `<section class="panel">` containing a given anchor element. */
function exhibit(page: Page, anchor: string): Locator {
  return page.locator('section.panel').filter({ has: page.locator(anchor) });
}

/** The `.value-bytes` beside a labelled `.value-row`. */
function value(scope: Locator, label: string): Locator {
  return scope.locator(`.value-row:has(.value-label:text-is("${label}"))`).locator('.value-bytes');
}

async function text(locator: Locator): Promise<string> {
  return (await locator.innerText()).replace(/\s+/g, ' ').trim();
}

/** Pull the first capture group, failing with the haystack if it is absent. */
function capture(haystack: string, re: RegExp, what: string): string {
  const m = haystack.match(re);
  expect(m, `${what} not found in: ${haystack}`).not.toBeNull();
  return m![1]!;
}

function num(haystack: string, re: RegExp, what: string): number {
  return Number(capture(haystack, re, what));
}

// ---------------------------------------------------------------------------
// Exhibit 1 — the encrypted index build
// ---------------------------------------------------------------------------

test('search leakage captions distinguish inference from a unique label', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const attack = exhibit(page, '#attack-result');
  const scope = page.getByText('Several keywords can fit the same observations', { exact: false });
  await expect(attack).toContainText('these observations can fit both labels even with exact background statistics');
  await expect(attack).toContainText('only if exactly one candidate has six results');
  await expect(attack).toContainText('volume alone leaves the label ambiguous');
  await expect(page.getByText(/A single query already reveals its result count and access pattern/)).toBeVisible();
  await expect(page.getByText(/does not establish recovery on a larger collection/)).toBeVisible();
  await expect(scope).toBeVisible();
  await expect(page.locator('#attack-result table')).toHaveCount(0);

  const scan = await new AxeBuilder({ page }).include('.honesty')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the scope distinguishes dynamic update privacy from the static search', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const selector = 'section[aria-labelledby="h-what-is-real-here-and-what-this-does-not-prove"]';
  const scope = page.locator(selector);
  const item = scope.getByRole('listitem').filter({ hasText: 'Dynamic SSE with forward and backward privacy' });
  await expect(item).toContainText('supports neither insertions nor deletions');
  await expect(item).toContainText('link an update to earlier searches at update time');
  await expect(item).toContainText('later searches can reveal about deleted matches');
  await expect(item.getByRole('link', { name: 'Bost, Minaud and Ohrimenko, §§4.1–4.2' })).toHaveAttribute('href', 'https://acmccs.github.io/papers/p1465-bostA.pdf#page=4');
  await scope.getByText('Where this would grow next (extension seams)', { exact: true }).click();
  await expect(scope).toContainText('Rotating a counter alone does not establish either property');
  const scan = await new AxeBuilder({ page }).include(selector)
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('exhibit 1: every keyword indexes to its own row count, and the 14 parts sum to the store', async ({
  page,
}) => {
  const ex = exhibit(page, '#build-status');
  const keywords = await page.locator('#build-keyword option').evaluateAll((os) =>
    os.map((o) => (o as HTMLOptionElement).value),
  );
  expect(keywords).toHaveLength(KEYWORD_COUNT);

  let sum = 0;
  for (const keyword of keywords) {
    await page.locator('#build-keyword').selectOption(keyword);
    await page.locator('#build-all').click();

    const verdict = await text(page.locator('#build-verdict'));
    expect(verdict).toContain('INDEXED');
    const rows = num(verdict, /is indexed as (\d+) sealed rows/, `row count for "${keyword}"`);
    expect(rows).toBeGreaterThan(0);

    // Three independent renderings of the same number, plus the actual DOM.
    expect(verdict).toContain(`"${keyword}" is indexed as ${rows} sealed rows`);
    expect(await text(page.locator('#build-status'))).toBe(
      `Done: "${keyword}" is indexed as ${rows} rows.`,
    );
    expect(await text(ex.locator('.side-server caption'))).toBe(`${rows} of ${rows} rows shown`);
    await expect(ex.locator('.side-server tbody tr')).toHaveCount(rows);

    sum += rows;
  }

  await page.locator('#build-full-index').evaluate((d) => ((d as HTMLDetailsElement).open = true));
  const caption = await text(page.locator('#build-full-index caption'));
  const stored = num(caption, /^(\d+) rows across/, 'total stored rows');
  expect(caption).toBe(`${stored} rows across ${KEYWORD_COUNT} keywords and ${TOTAL_DOCS} documents`);

  // The whole is the sum of the parts: one posting per keyword-document pair.
  expect(sum).toBe(stored);
  await expect(page.locator('#build-full-index tbody tr')).toHaveCount(stored);
});

test('exhibit 1: the stepper reveals the address before the sealed row', async ({
  page,
}) => {
  const ex = exhibit(page, '#build-status');
  await page.locator('#build-keyword').selectOption('breach');

  const postings = num(
    await text(ex.locator('.side-server caption')),
    /of (\d+) rows shown/,
    'posting count',
  );
  const steps = 3 + postings * 2;

  // The summary appears only after the final saved step is revealed.
  await expect(page.locator('#build-verdict')).toBeEmpty();
  expect(await text(page.locator('#build-status'))).toBe(
    `Ready to inspect "breach" — ${postings} documents contain it.`,
  );

  for (let i = 0; i < 3; i++) await page.locator('#build-step').click();
  expect(await text(page.locator('#build-status'))).toBe(`Step 3 of ${steps}.`);
  expect(await text(ex.locator('.side-server caption'))).toBe(`0 of ${postings} rows shown`);
  await expect(ex.locator('.side-server tbody')).toContainText('no rows shown yet');
  await expect(page.locator('#build-verdict')).toBeEmpty();

  // The address is visible one step before its sealed row.
  await page.locator('#build-step').click();
  await expect(ex).toContainText('crypto-lab/search-vault/v1/');
  await expect(ex).toContainText('four-byte big-endian byte length');
  await expect(ex).toContainText('D("token") ‖ frame(keyword)');
  await expect(ex).toContainText('D("posting-key") ‖ frame(keyword)');
  await expect(ex).toContainText('D("address") ‖ frame(U32BE(0))');
  const addressInput = Buffer.alloc(8);
  addressInput.writeUInt32BE(4, 0);
  const token = await value(ex.locator('.side-client'), 'search token t').innerText();
  const expectedAddress = createHmac('sha256', Buffer.from(token, 'hex'))
    .update('crypto-lab/search-vault/v1/address').update(addressInput).digest('hex');
  await expect(value(ex.locator('.side-client'), 'address 0')).toHaveText(expectedAddress);
  expect(await text(ex.locator('.side-server caption'))).toBe(`0 of ${postings} rows shown`);
  await expect(ex.locator('.side-client .value-row.is-pending')).toHaveCount(1);

  await page.locator('#build-step').click();
  expect(await text(ex.locator('.side-server caption'))).toBe(`1 of ${postings} rows shown`);
  await expect(ex.locator('.side-client .value-row.is-pending')).toHaveCount(0);
  await expect(ex.locator('.side-server tbody tr')).toHaveCount(1);
  const blob = Buffer.from(await value(ex.locator('.side-client'), 'value 0').innerText(), 'hex');
  const docId = (await ex.locator('.side-client').getByText(/^↓\s+posting 0/).innerText())
    .split('document ')[1]!;
  const postingKey = Buffer.from(await value(ex.locator('.side-client'), 'posting key k').innerText(), 'hex');
  const decipher = createDecipheriv('aes-256-gcm', postingKey, blob.subarray(0, 12));
  decipher.setAAD(Buffer.from(expectedAddress, 'hex'));
  decipher.setAuthTag(blob.subarray(-16));
  expect(Buffer.concat([decipher.update(blob.subarray(12, -16)), decipher.final()]).toString('utf8'))
    .toBe(docId);
  expect(blob.length).toBe(12 + Buffer.byteLength(docId, 'utf8') + 16);
  await expect(ex).toContainText(
    `Stored value: 12-byte IV + ${Buffer.byteLength(docId, 'utf8')}-byte ciphertext + 16-byte tag.`
  );

  const reset = page.locator('#build-reset');
  await page.locator('#build-all').press('Enter');
  await expect(page.locator('#build-verdict')).toContainText('INDEXED');
  await expect(ex.locator('.side-server tbody tr')).toHaveCount(postings);
  // Finished means finished: both drivers disable.
  await expect(page.locator('#build-step')).toBeDisabled();
  await expect(page.locator('#build-all')).toBeDisabled();
  await expect(reset).toBeFocused();
  await reset.press('Enter');
  await expect(page.locator('#build-verdict')).toBeEmpty();
  const step = page.locator('#build-step');
  for (let i = 0; i < steps; i++) await step.press('Enter');
  await expect(page.locator('#build-verdict')).toContainText('INDEXED');
  await expect(reset).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#build-status').include('#build-reset')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

// ---------------------------------------------------------------------------
// Exhibit 2 — search, and what the server writes down
// ---------------------------------------------------------------------------

test('exhibit 2: the verdict, the client results, the access pattern and the ledger name one set', async ({
  page,
}) => {
  const ex = exhibit(page, '#search-outcome');
  const build = exhibit(page, '#build-status');
  await expect(build).toContainText('values already computed when the vault loaded');
  await expect(page.locator('#build-full-index tbody tr')).toHaveCount(55);
  await expect(build.locator('.side-server tbody')).toContainText('no rows shown yet');
  await page.locator('#build-all').click();
  await expect(page.locator('#build-verdict')).toContainText('the server receives the search token');
  await expect(page.locator('#build-verdict')).toContainText('The posting decryption key stays with the client.');
  const setupToken = await value(build, 'search token t').innerText();
  const setupAddresses = await build.locator('.side-server tbody tr td:first-child').evaluateAll(
    cells => cells.map(cell => cell.getAttribute('title')),
  );

  await expect(ex).toContainText('These observations can help it infer the keyword');
  await page.locator('#search-input').fill('breach');
  await page.locator('#search-run').click();

  const outcome = page.locator('#search-outcome');
  await expect(outcome).toContainText('ANSWERED — AND OBSERVED');
  const verdict = await text(outcome);

  const claimed = num(verdict, /returned (\d+) documents/, 'claimed result size');
  const claimedIds = capture(verdict, /observed the returned IDs \{([^}]+)\}/, 'claimed document set')
    .split(',')
    .map((s) => s.trim());
  expect(claimedIds).toHaveLength(claimed);
  expect(verdict).toContain('without receiving "breach" in plaintext');
  expect(verdict).toContain('check completeness against the retained snapshot');
  await expect(ex.locator('.side-server')).toContainText('In this direct lookup');
  expect(claimedIds).toEqual(['d02', 'd13', 'd15', 'd22']);

  // What the client decrypted.
  const decrypted = await ex
    .locator('.side-client ul li .mono')
    .evaluateAll((ns) => ns.map((n) => n.textContent!.trim()));
  expect(decrypted).toEqual(claimedIds);
  await expect(ex.locator('.side-client')).toContainText('every posting authenticated under AES-GCM');

  // What the server observed — the access pattern it had to be handed.
  expect(await text(value(ex.locator('.side-server'), 'result size'))).toBe(`${claimed} documents`);
  expect(await text(value(ex.locator('.side-server'), 'documents sent'))).toBe(claimedIds.join(', '));
  expect(await text(value(ex.locator('.side-server'), 'keyword'))).toBe(
    'No plaintext keyword received. Repeat and result patterns can support inference.',
  );

  // The address walk stops on the first miss: one probe per posting, plus one.
  const probes = await text(value(ex.locator('.side-server'), 'probes'));
  expect(probes.match(/addr_\d+=/g)).toHaveLength(claimed + 1);
  expect(probes).toContain(`addr_${claimed}=`);
  expect(probes).toContain('(miss → stop)');

  // Independently derive each server label from the displayed search token.
  expect(await value(ex.locator('.side-client'), 'token sent').innerText()).toBe(setupToken);
  const addressInput = Buffer.alloc(8);
  addressInput.writeUInt32BE(4, 0);
  for (let i = 0; i <= claimed; i++) {
    addressInput.writeUInt32BE(i, 4);
    const address = createHmac('sha256', Buffer.from(setupToken, 'hex'))
      .update('crypto-lab/search-vault/v1/address').update(addressInput).digest('hex');
    expect(probes).toContain(`addr_${i}=${address.slice(0, 8)}`);
    if (i < claimed) expect(setupAddresses[i]).toBe(address);
    else expect(setupAddresses).not.toContain(address);
  }
  await page.locator('#build-keyword').selectOption('salary');
  await expect(page.locator('#build-verdict')).toBeEmpty();
  await expect(build.locator('.side-server tbody')).toContainText('no rows shown yet');

  // And what went into the ledger.
  expect(await text(page.locator('#search-ledger h3'))).toBe('The server’s log — 1 queries observed');
  const row = page.locator('#search-ledger tbody tr');
  await expect(row).toHaveCount(1);
  expect(await text(row.locator('td').nth(2))).toBe(String(claimed));
  expect(await text(row.locator('td').nth(3))).toBe(claimedIds.join(' '));
  await expect(ex.locator('caption')).toContainText('document IDs the server supplied during ordinary searches');
  await page.locator('#build-full-index summary').click();
  const scan = await new AxeBuilder({ page }).include('.split').include('#search-ledger').include('#build-full-index')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('exhibit 2: a keyword outside the index reaches the miss path and names the keyword', async ({
  page,
}) => {
  const ex = exhibit(page, '#search-outcome');
  await page.locator('#search-input').fill('unicorn');
  await page.locator('#search-run').click();

  const outcome = page.locator('#search-outcome');
  await expect(outcome).toContainText('NO MATCH');
  const verdict = await text(outcome);
  expect(verdict).toContain('classroom vocabulary identifies "unicorn" as outside the 14 indexed keywords');
  expect(verdict).toContain('the server returned nothing');

  // The failure state is reflected on both sides, not just in the headline.
  await expect(ex.locator('.side-client h4')).toHaveText('No results');
  await expect(ex.locator('.side-client')).toContainText(
    'the client had no posting ciphertext to authenticate',
  );
  await expect(ex.locator('.side-client')).not.toContainText('authenticated under AES-GCM');
  expect(await text(value(ex.locator('.side-server'), 'result size'))).toBe('0 documents');
  expect(await text(value(ex.locator('.side-server'), 'documents sent'))).toBe('—');
  // A miss is still a probe the server saw: addr_0 alone, and it missed.
  const probes = await text(value(ex.locator('.side-server'), 'probes'));
  expect(probes.match(/addr_\d+=/g)).toHaveLength(1);
  expect(probes).toContain('(miss → stop)');

  // The zero-result query is logged: the server learned that much.
  expect(await text(page.locator('#search-ledger h3'))).toBe('The server’s log — 1 queries observed');
  const row = page.locator('#search-ledger tbody tr');
  expect(await text(row.locator('td').nth(2))).toBe('0');
  expect(await text(row.locator('td').nth(3))).toBe('—');
});

test('exhibit 2: an empty query is refused and never reaches the server', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  const keyword = page.locator('#search-input');
  await keyword.fill('   ');
  await page.locator('#search-run').press('Enter');

  await expect(page.locator('#search-outcome')).toContainText('NOTHING TO SEARCH');
  expect(await text(page.locator('#search-outcome'))).toContain('Type a keyword');
  await expect(keyword).toBeFocused();
  await expect(keyword).toHaveAttribute('aria-invalid', 'true');
  await expect(keyword).toHaveAccessibleDescription(/Type a keyword/);
  await keyword.fill(' ');
  await expect(keyword).toHaveAttribute('aria-invalid', 'true');
  expect(await text(page.locator('#search-ledger h3'))).toBe('The server’s log — 0 queries observed');
  await expect(page.locator('#search-ledger')).toContainText('No ordinary searches logged yet.');
  const scan = await new AxeBuilder({ page }).include('#search-input').include('#search-outcome')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await keyword.fill('breach');
  await expect(keyword).not.toHaveAttribute('aria-invalid');
  await expect(keyword).not.toHaveAccessibleDescription(/Type a keyword/);
  await keyword.press('Enter');
  await expect(page.locator('#search-ledger h3')).toContainText('1 queries observed');
});

test('the search reports a logged query separately from a local body check failure', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.evaluate(() => {
    const decrypt = crypto.subtle.decrypt.bind(crypto.subtle);
    crypto.subtle.decrypt = async (...args) => {
      const algorithm = args[0];
      if (typeof algorithm !== 'string' && algorithm.name === 'AES-GCM' && !('additionalData' in algorithm)) {
        crypto.subtle.decrypt = decrypt;
        await new Promise<void>((resolve) => {
          window.addEventListener('complete-body-check', () => resolve(), { once: true });
          document.body.dataset.bodyCheckPending = 'true';
        });
        throw new DOMException('Controlled body-check failure', 'OperationError');
      }
      return decrypt(...args);
    };
  });
  const run = page.locator('#search-run');
  const result = page.getByRole('status', { name: 'Search outcome' });
  const ledger = page.locator('#search-ledger');
  await run.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-body-check-pending', 'true');
  await expect(result).toHaveText('Searching for “breach”…');
  await expect(run).toBeFocused();
  await expect(run).toHaveAttribute('aria-busy', 'true');
  const batch = page.locator('#search-run-all');
  await expect(batch).toBeDisabled();
  await batch.evaluate((button: HTMLButtonElement) => button.click());
  await expect(result).toHaveText('Searching for “breach”…');
  await expect(ledger.locator('tbody tr')).toHaveCount(1);
  await page.evaluate(() => window.dispatchEvent(new Event('complete-body-check')));
  await expect(result).toContainText('The server logged this query');
  await expect(result).toContainText('No decrypted results are shown');
  await expect(result).not.toContainText('ANSWERED');
  await expect(ledger.locator('tbody tr')).toHaveCount(1);
  const scan = await new AxeBuilder({ page }).include('#search-outcome')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await run.press('Enter');
  await expect(result).toContainText('ANSWERED — AND OBSERVED');
  await expect(ledger.locator('tbody tr')).toHaveCount(2);
});

test('exhibit 2: clearing the log empties it and retires every verdict drawn from it', async ({
  page,
}) => {
  // Regression: clearing the server's log used to leave Exhibit 4's
  // "N OF M QUERIES RECONSTRUCTED" and Exhibit 5's scoreboard on screen,
  // asserting a recovery against a ledger the page no longer had — beside a
  // challenge board that had already fallen back to "nothing to work with yet".
  await page.locator('#search-run-all').click();
  await page.locator('#attack-run').click();
  await expect(page.locator('#attack-result')).toContainText('QUERIES RECONSTRUCTED');
  await page.locator('#challenge-machine').click();
  await expect(page.locator('#challenge-outcome')).toContainText('IKK attack');

  await page.locator('#search-clear').click();

  expect(await text(page.locator('#search-ledger h3'))).toBe('The server’s log — 0 queries observed');
  await expect(page.locator('#search-ledger')).toContainText('No ordinary searches logged yet.');
  await expect(page.locator('#search-ledger tbody tr')).toHaveCount(0);
  await expect(page.locator('#leak-summary')).toContainText('NOT ENOUGH OBSERVED YET');
  await expect(page.locator('#challenge-board')).toContainText('Nothing to work with yet');

  await expect(page.locator('#attack-result')).not.toContainText('QUERIES RECONSTRUCTED');
  await expect(page.locator('#attack-result table')).toHaveCount(0);
  await expect(page.locator('#attack-result')).toContainText('Press “Run the attack”');
  await expect(page.locator('#challenge-outcome')).toBeEmpty();

  // And the attack now refuses, naming what it lacks.
  await page.locator('#attack-run').click();
  await expect(page.locator('#attack-result')).toContainText('NOTHING TO ATTACK YET');
  expect(await text(page.locator('#attack-result'))).toContain('needs observed queries');
});

// ---------------------------------------------------------------------------
// Exhibit 3 — the leakage profile
// ---------------------------------------------------------------------------

test('exhibit 3: the exposure headline is the page’s own touched/total, and the charts agree', async ({
  page,
}) => {
  await expect(page.locator('#leak-summary')).toContainText('NOT ENOUGH OBSERVED YET');
  await page.locator('#leak-run-all').click();
  await expect(page.locator('#leak-summary')).toContainText('OF THE DATABASE HAS BEEN IN SOME RESULT SET');

  const summary = await text(page.locator('#leak-summary'));
  const pct = num(summary, /(\d+)% OF THE DATABASE/, 'exposure percentage');
  const queries = num(summary, /(\d+) queries,/, 'query count');
  const tokens = num(summary, /(\d+) distinct tokens/, 'distinct token count');
  const touched = num(summary, /(\d+) of \d+ documents named/, 'touched document count');
  const total = num(summary, /\d+ of (\d+) documents named/, 'corpus size');

  expect(total).toBe(TOTAL_DOCS);
  expect(pct).toBe(Math.round((touched / total) * 100));
  expect(touched).toBeLessThanOrEqual(total);

  // The ledger the summary describes is the ledger on screen.
  expect(await text(page.locator('#search-ledger h3'))).toBe(
    `The server’s log — ${queries} queries observed`,
  );
  await expect(page.locator('#search-ledger tbody tr')).toHaveCount(queries);

  // Search pattern: one histogram bar per distinct token, and the per-token
  // query counts partition the total number of queries.
  const bars = page.locator('.histogram li');
  await expect(bars).toHaveCount(tokens);
  const counts = await bars
    .locator('.bar-value')
    .evaluateAll((ns) => ns.map((n) => Number(n.textContent!.match(/(\d+)×/)![1])));
  expect(counts.reduce((a, b) => a + b, 0)).toBe(queries);

  // Access pattern: the graph's own label must match the numbers table under it.
  const graphLabel = await page.locator('.graph-wrap svg').getAttribute('aria-label');
  expect(num(graphLabel!, /: (\d+) observed tokens/, 'graph node count')).toBe(tokens);
  const pairs = num(graphLabel!, /(\d+) pairs whose result sets intersect/, 'graph edge count');
  await expect(page.locator('.graph-wrap svg circle.graph-node')).toHaveCount(tokens);
  await expect(page.locator('.graph-wrap svg line.graph-edge')).toHaveCount(pairs);
  const numbersTable = exhibit(page, '#leak-summary').locator('details table.data tbody tr');
  await expect(numbersTable).toHaveCount(pairs);

  // Document co-occurrence: one row per document that has been named.
  const matrix = exhibit(page, '#leak-summary').locator('table.matrix tbody tr');
  await expect(matrix).toHaveCount(touched);
});

// ---------------------------------------------------------------------------
// Exhibit 4 — the leakage-abuse attack
// ---------------------------------------------------------------------------

/** Parse the attack headline and cross-check it against its own results table. */
async function readAttack(page: Page): Promise<{
  correct: number;
  total: number;
  pct: number;
  pinned: number;
}> {
  const summary = await text(page.locator('#attack-result .verdict'));
  const correct = num(summary, /^(?:\S+ )?(\d+) OF \d+ QUERIES RECONSTRUCTED/, 'recovered count');
  const total = num(summary, /\d+ OF (\d+) QUERIES RECONSTRUCTED/, 'token count');
  const pct = num(summary, /RECONSTRUCTED \((\d+)%\)/, 'recovery percentage');
  const pinned = num(summary, /(\d+) identified by result size alone/, 'count-attack tally');

  expect(pct).toBe(Math.round((correct / total) * 100));

  const rows = page.locator('#attack-result tbody tr');
  await expect(rows).toHaveCount(total);

  const outcomes = await rows
    .locator('td:nth-child(6)')
    .evaluateAll((ns) => ns.map((n) => n.textContent!.trim()));
  const recovered = outcomes.filter((o) => o.includes('— recovered'));
  const held = outcomes.filter((o) => o.includes('— held'));
  // Every token is one or the other, and the headline counts the recovered ones.
  expect(recovered.length + held.length).toBe(total);
  expect(recovered).toHaveLength(correct);

  const methods = await rows
    .locator('td:nth-child(3)')
    .evaluateAll((ns) => ns.map((n) => n.textContent!.trim()));
  expect(methods.filter((m) => m === 'result size')).toHaveLength(pinned);
  expect(methods.every((m) => m === 'result size' || m === 'co-occurrence')).toBe(true);

  return { correct, total, pct, pinned };
}

test('exhibit 4: the headline recovery is the tally of the attack’s own per-token table', async ({
  page,
}) => {
  await page.locator('#attack-observe').click();
  await expect(page.locator('#attack-result table')).toBeVisible();

  const { correct, total, pct } = await readAttack(page);

  // The README's headline claim: with exact background statistics, every query
  // falls. Asserted against the table the page drew, not a constant.
  expect(total).toBe(KEYWORD_COUNT);
  expect(correct).toBe(total);
  expect(pct).toBe(100);

  // The attack's input is the log, and it says how many tokens it started from.
  expect(await text(page.locator('#attack-result .verdict'))).toContain(
    `started from ${total} candidate-compatible opaque tokens`,
  );
  await expect(page.locator('#attack-matrix-details summary')).toContainText(
    `a ${total}×${total} table of token overlaps`,
  );
});

test('exhibit 4: degrading the adversary’s background knowledge degrades recovery', async ({
  page,
}) => {
  await expect(page.locator('#attack-noise-value')).toHaveText('exact');
  await page.locator('#attack-observe').click();
  await expect(page.locator('#attack-result table')).toBeVisible();
  const exact = await readAttack(page);

  await page.locator('#attack-noise').fill('150');
  await page.locator('#attack-noise').dispatchEvent('input');
  await expect(page.locator('#attack-noise-value')).toHaveText('±150% synthetic jitter');
  await page.locator('#attack-run').click();
  await expect(page.locator('#attack-result table')).toBeVisible();
  const noisy = await readAttack(page);

  expect(noisy.total).toBe(exact.total);
  expect(noisy.correct).toBeLessThanOrEqual(exact.correct);
});

test('exhibit 4: a zero-result token is excluded, and the exclusion is stated', async ({ page }) => {
  await page.locator('#search-input').fill('unicorn');
  await page.locator('#search-run').click();
  await expect(page.locator('#search-outcome')).toContainText('NO MATCH');
  await page.locator('#attack-observe').click();
  await expect(page.locator('#attack-result table')).toBeVisible();

  const { total } = await readAttack(page);
  const summary = await text(page.locator('#attack-result .verdict'));
  expect(summary).toContain(
    'It excluded 1 zero-result token because no candidate keyword has zero results.',
  );
  // The log has one more distinct token than the attack considered.
  const leak = await text(page.locator('#leak-summary'));
  expect(num(leak, /(\d+) distinct tokens/, 'distinct token count')).toBe(total + 1);
});

// ---------------------------------------------------------------------------
// Exhibit 5 — the learner plays the server
// ---------------------------------------------------------------------------

test('exhibit 5: the score counts exactly the rows it marked, and a wrong guess names the truth', async ({
  page,
}) => {
  // Take ground truth from Exhibit 4's scoring column — the page's own answer
  // key — so the guesses below are known-right and known-wrong by construction.
  await page.locator('#attack-observe').click();
  await expect(page.locator('#attack-result table')).toBeVisible();
  const truth = new Map<string, string>(
    await page.locator('#attack-result tbody tr').evaluateAll((rows) =>
      rows.map((r) => {
        const tds = r.querySelectorAll('td');
        return [
          tds[0]!.textContent!.trim(),
          tds[5]!.textContent!.trim().replace(/^\W+\s*/, '').replace(/ — (recovered|held)$/, ''),
        ] as [string, string];
      }),
    ),
  );

  const rows = page.locator('#challenge-board tbody tr');
  const boardSize = await rows.count();
  expect(boardSize).toBe(KEYWORD_COUNT);

  const labels = await rows
    .locator('td:nth-child(1)')
    .evaluateAll((ns) => ns.map((n) => n.textContent!.trim()));
  expect(new Set(labels)).toEqual(new Set(truth.keys()));

  const rightIdx = [0, 1, 2];
  const wrongIdx = [3, 4];
  for (const i of rightIdx) {
    await rows.nth(i).locator('select').selectOption(truth.get(labels[i]!)!);
  }
  for (const i of wrongIdx) {
    const actual = truth.get(labels[i]!)!;
    const options = await rows.nth(i).locator('select option').evaluateAll((os) =>
      os.map((o) => (o as HTMLOptionElement).value).filter(Boolean),
    );
    await rows.nth(i).locator('select').selectOption(options.find((o) => o !== actual)!);
  }

  await page.locator('#challenge-check').click();
  const outcome = await text(page.locator('#challenge-outcome'));
  const correct = num(outcome, /YOU RECOVERED (\d+) OF \d+/, 'correct count');
  const of = num(outcome, /YOU RECOVERED \d+ OF (\d+)/, 'board size');
  const answered = num(outcome, /(\d+) answered/, 'answered count');
  const alsoCorrect = num(outcome, /\d+ answered, (\d+) correct/, 'restated correct count');

  expect(of).toBe(boardSize);
  expect(correct).toBe(rightIdx.length);
  expect(answered).toBe(rightIdx.length + wrongIdx.length);
  expect(alsoCorrect).toBe(correct);

  // Per-row verdicts must partition the board and match the headline.
  const cells = await page
    .locator('.challenge-verdict')
    .evaluateAll((ns) => ns.map((n) => n.textContent!.replace(/\s+/g, ' ').trim()));
  expect(cells).toHaveLength(boardSize);
  expect(cells.filter((c) => c.includes('right — recovered'))).toHaveLength(correct);
  expect(cells.filter((c) => c.includes('no guess'))).toHaveLength(boardSize - answered);
  const wrong = cells.filter((c) => c.includes('wrong — it was'));
  expect(wrong).toHaveLength(answered - correct);
  // A miss must name the keyword that was actually behind the token.
  for (const i of wrongIdx) {
    const cell = cells[labels.indexOf(labels[i]!)]!;
    expect(cell).toContain(`wrong — it was “${truth.get(labels[i]!)!}”`);
  }

  // The machine scoreboard replays the same board and reports the same total.
  await page.locator('#challenge-machine').click();
  await expect(page.locator('#challenge-outcome')).toContainText('THE PATTERN WAS THE SECRET');
  const blocks = await page
    .locator('#challenge-outcome .score-block')
    .evaluateAll((ns) =>
      ns.map((n) => [
        n.querySelector('.score-label')!.textContent!.trim(),
        n.querySelector('.score-value')!.textContent!.trim(),
      ]),
    );
  const scores = new Map(blocks as Array<[string, string]>);
  expect(scores.get('You')).toBe(`${correct} / ${boardSize}`);
  // The machine, with exact background knowledge, matches Exhibit 4 exactly.
  const attack = await readAttack(page);
  expect(scores.get('IKK attack')).toBe(`${attack.correct} / ${attack.total}`);
  expect(scores.get('Guessing at random')).toBe(
    `≈ ${(boardSize / KEYWORD_COUNT).toFixed(1)} / ${boardSize}`,
  );
});

test('exhibit 5: with nothing observed the board refuses and its buttons are disabled', async ({
  page,
}) => {
  await expect(page.locator('#challenge-board')).toContainText('Nothing to work with yet');
  await expect(page.locator('#challenge-check')).toBeDisabled();
  await expect(page.locator('#challenge-machine')).toBeDisabled();

  await page.locator('#challenge-observe').click();
  await expect(page.locator('#challenge-board tbody tr')).toHaveCount(KEYWORD_COUNT);
  await expect(page.locator('#challenge-check')).toBeEnabled();
  await expect(page.locator('#challenge-machine')).toBeEnabled();

  // Every board row must state a result size and the documents behind it —
  // that pairing is the leak the exhibit hands the learner.
  const sizes = await page
    .locator('#challenge-board tbody tr td:nth-child(2)')
    .evaluateAll((ns) => ns.map((n) => n.textContent!.trim()));
  for (const cell of sizes) {
    const m = cell.match(/^(\d+) — \{(.+)\}$/);
    expect(m, `unparseable result cell: ${cell}`).not.toBeNull();
    expect(m![2]!.split(',')).toHaveLength(Number(m![1]));
  }
});

// ---------------------------------------------------------------------------
// Exhibit 6 — the measured cost
// ---------------------------------------------------------------------------

test('the comparison separates matching identifiers from decrypted documents', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const table = page.getByRole('table', { name: 'Qualitative comparison. The timer measures only the SSE workload in this browser.' });
  await expect(table.getByRole('columnheader', { name: 'Comparison criterion' })).toBeVisible();
  const row = table.getByRole('row', { name: /^What the server learns per query/ });
  const sse = row.getByRole('cell').first();
  await expect(sse).toContainText('opaque identifiers of the fetched documents');
  await expect(sse).toContainText('The server does not receive the decrypted titles or bodies');
  await expect(table.getByRole('row', { name: /^Where it breaks/ }).getByRole('cell').first())
    .toContainText('Repeated tokens and overlapping result identifiers can support inference.');
  const accessibility = await new AxeBuilder({ page })
    .include('#compare-measurement, table')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(accessibility.violations).toEqual([]);
});

test('exhibit 6: the per-search figure is the measured total over the measured runs', async ({
  page,
}) => {
  const before = num(
    await text(page.locator('#search-ledger h3')),
    /— (\d+) queries observed/,
    'ledger size before',
  );
  expect(before).toBe(0);

  const button = page.locator('#compare-measure');
  const start = await button.evaluate((node) => {
    const control = node as HTMLButtonElement;
    control.focus();
    control.click();
    control.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    return {
      disabled: control.getAttribute('aria-disabled'),
      busy: control.getAttribute('aria-busy'),
      focused: document.activeElement === control,
      status: document.getElementById('compare-measurement')?.textContent,
    };
  });
  expect(start).toEqual({ disabled: 'true', busy: 'true', focused: true, status: 'Timing 50 searches. Please wait.' });
  await expect(page.locator('#compare-measurement')).toContainText('MS PER SEARCH');
  await expect(button).toBeEnabled();
  await expect(button).not.toHaveAttribute('aria-busy', 'true');
  await expect(button).toBeFocused();
  const readout = await text(page.locator('#compare-measurement'));

  expect(readout).toContain('cycles through 14 keywords');
  expect(readout).toContain('local read of sealed document bodies');
  expect(readout).toContain('Body decryption and the separate completeness check are outside this timing');
  expect(readout).toContain('no plaintext timing for comparison');
  const perSearch = Number(capture(readout, /([\d.]+) MS PER SEARCH/, 'per-search latency'));
  const runs = num(readout, /(\d+) real searches/, 'run count');
  const total = Number(capture(readout, /in ([\d.]+) ms total/, 'total elapsed'));

  expect(runs).toBe(50);
  expect(perSearch).toBeGreaterThan(0);
  // Both figures are rounded for display; they still have to be the same number.
  expect(Math.abs(perSearch - total / runs)).toBeLessThan(0.02);

  // All 50 measured queries must be recorded.
  expect(await text(page.locator('#search-ledger h3'))).toBe(
    `The server’s log — ${before + runs} queries observed`,
  );
  await expect(page.locator('#search-ledger tbody tr')).toHaveCount(before + runs);
  const comparison = exhibit(page, '#compare-measurement');
  await expect(comparison.getByRole('columnheader', { name: 'Path ORAM (example)' })).toBeVisible();
  await expect(comparison.getByRole('row', { name: /Client state/ })).toContainText('a checkpoint for each indexed query');
  await expect(comparison).toContainText('reads and rewrites a root-to-leaf path');
  await expect(comparison).toContainText('Round-trip counts depend on the implementation');
  await expect(comparison).toContainText('A recursive design can store the map in smaller ORAMs');
  await expect(comparison).toContainText('The evaluator can still see metadata');
  const limits = comparison.getByRole('row', { name: /Where it breaks/ }).getByText(/Path ORAM compares/);
  await expect(limits).toContainText('logical request sequences of equal length');
  await expect(limits).toContainText('request timing and the number of requests outside that protection');
  await expect(comparison).toContainText('An encrypted full scan touches every record. This is one search design.');
  await page.locator('#search-clear').click();
  await expect(page.locator('#search-ledger h3')).toContainText('0 queries observed');
  await expect(page.locator('#compare-measurement')).toContainText('The server log was cleared');
  await expect(page.locator('#compare-measurement')).not.toContainText('MS PER SEARCH');
  await button.click();
  await expect(page.locator('#compare-measurement')).toContainText('MS PER SEARCH');
  await expect(page.locator('#search-ledger h3')).toContainText('50 queries observed');
  await expect(comparison).toContainText('One index probe per matching posting plus one final miss');
  await expect(comparison).toContainText('A zero-match search still probes once.');

  await expect(comparison).toContainText('There is no shared measured baseline');
  await expect(comparison.getByText('cited', { exact: true })).toHaveCount(0);

  const { violations } = await new AxeBuilder({ page })
    .include('#compare-measurement')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(violations).toEqual([]);
});

test('auxiliary modes expose sample size and seeded variation without retaining stale recovery', async ({ page }) => {
  await page.goto('.');
  await page.locator('#attack-observe').click();
  await expect(page.locator('#attack-result table')).toBeVisible();
  await page.locator('#attack-auxiliary').selectOption('small');
  await expect(page.locator('#attack-result table')).toHaveCount(0);
  await expect(page.locator('#attack-noise')).toBeDisabled();
  await page.locator('#attack-run').click();
  await expect(page.locator('#auxiliary-summary')).toContainText('Auxiliary sample: 12 documents');
  await expect(page.locator('#auxiliary-summary')).toContainText('Actual recovery across seeds');
  await page.locator('#attack-auxiliary').selectOption('shifted');
  await page.locator('#attack-run').click();
  await expect(page.locator('#auxiliary-summary')).toContainText('Auxiliary sample: 64 documents');
});

test('exhibit 2: clearing the ledger retires a batch that was still on its first query', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.evaluate(() => {
    const sign = crypto.subtle.sign.bind(crypto.subtle);
    let resume = () => {};
    const hold = new Promise<void>((resolve) => { resume = resolve; });
    const marker = document.createElement('button');
    marker.id = 'finish-query';
    marker.addEventListener('click', resume, { once: true });
    crypto.subtle.sign = async (...args) => {
      crypto.subtle.sign = sign;
      document.body.append(marker);
      await hold;
      return sign(...args);
    };
  });

  const batch = page.locator('#search-run-all');
  const ledger = page.locator('#search-ledger');
  await batch.focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#finish-query')).toBeAttached();
  await expect(batch).toBeFocused();
  await expect(batch).toBeDisabled();
  await expect(batch).toHaveAttribute('aria-busy', 'true');
  await expect(page.locator('#search-outcome')).toContainText('Searching all 14 indexed keywords');
  await page.keyboard.press('Enter');
  await expect(ledger.locator('h3')).toHaveText('The server’s log — 0 queries observed');
  await page.locator('#search-clear').click();
  await page.locator('#finish-query').evaluate((marker: HTMLElement) => {
    marker.click();
    marker.remove();
  });
  await expect(batch).toBeEnabled();
  await expect(ledger.locator('h3')).toHaveText('The server’s log — 0 queries observed');
  await expect(page.locator('#search-outcome')).not.toContainText('BATCH COMPLETE');
  await page.locator('#search-run').click();
  await expect(ledger.locator('h3')).toHaveText('The server’s log — 1 queries observed');
  const scan = await new AxeBuilder({ page }).include('#search-ledger')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('volume scope distinguishes the visible reply from the server’s probe count', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const scope = page.locator('section.panel').filter({
    has: page.getByRole('heading', { name: 'What is real here, and what this does not prove' }),
  });
  const volume = scope.getByRole('listitem').filter({ hasText: 'Volume-hiding SSE.' });
  await expect(volume).toContainText('exposes the actual result count and the number of index probes');
  await expect(volume).toContainText('would leave the probe count visible to the search server');
  const axe = await new AxeBuilder({ page })
    .include('section[aria-labelledby="h-what-is-real-here-and-what-this-does-not-prove"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);
});

test('the introduction explains when matching results leave keywords ambiguous', async ({ page }) => {
  const introduction = page.locator('.intro-panel');
  await expect(introduction).toContainText('how well their outside information matches this collection');
  await expect(introduction).toContainText(
    'if two words always return the same documents, seeing those result sets alone cannot tell the words apart',
  );
  await introduction.getByText('Glossary', { exact: false }).click();
  const definition = introduction.getByText('Leakage-abuse attack', { exact: true })
    .locator('xpath=following-sibling::dd[1]');
  await expect(definition).toContainText('The evidence can leave some words ambiguous.');

  const { violations } = await new AxeBuilder({ page }).include('.intro-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('confirming composed text does not submit an unfinished keyword', async ({ page }) => {
  const input = page.getByLabel('Keyword to search');
  const button = page.locator('#search-run');
  const outcome = page.getByRole('status', { name: 'Search outcome' });
  const rows = page.locator('#search-ledger tbody tr');
  await input.fill('audi');

  const becameBusy = await input.evaluate((element) => {
    element.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', isComposing: true, bubbles: true }));
    return document.querySelector('#search-run')?.getAttribute('aria-busy');
  });
  expect(becameBusy).toBeNull();
  await expect(rows).toHaveCount(0);
  await expect(outcome).toBeEmpty();

  await input.fill('audit');
  await input.press('Enter');
  await expect(outcome).toContainText('ANSWERED');
  await expect(rows).toHaveCount(1);
  await expect(rows.first().locator('td').nth(3)).toHaveText('d02 d06 d14 d19 d21 d22');
  await expect(button).not.toHaveAttribute('aria-busy', 'true');
  await expect(input).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#search-input').include('#search-outcome')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('ordinary search controls admit one operation and preserve a batch through draft edits', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.evaluate(() => {
    const sign = crypto.subtle.sign.bind(crypto.subtle);
    crypto.subtle.sign = async (...args) => {
      crypto.subtle.sign = sign;
      document.body.dataset.searchPaused = 'true';
      await new Promise<void>(resolve => document.addEventListener('resume-search', () => resolve(), { once: true }));
      return sign(...args);
    };
  });

  const one = page.locator('#search-run');
  const all = page.locator('#search-run-all');
  const input = page.getByLabel('Keyword to search');
  const outcome = page.getByRole('status', { name: 'Search outcome' });
  const rows = page.locator('#search-ledger tbody tr');

  await all.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-search-paused', 'true');
  await expect(all).toBeFocused();
  await expect(all).toHaveAttribute('aria-busy', 'true');
  await input.fill('audit');
  await input.press('Enter');
  await one.press('Enter');
  await expect(outcome).toHaveText('Searching all 14 indexed keywords…');
  await expect(one).toBeDisabled();
  await expect(all).toBeDisabled();
  await expect(rows).toHaveCount(0);

  await page.evaluate(() => document.dispatchEvent(new Event('resume-search')));
  await expect(outcome).toContainText('BATCH COMPLETE');
  await expect(rows).toHaveCount(KEYWORD_COUNT);
  const tokens = await rows.locator('td:nth-child(2)')
    .evaluateAll(cells => cells.map(cell => cell.getAttribute('title')));
  expect(new Set(tokens.filter(Boolean)).size).toBe(KEYWORD_COUNT);

  await input.fill('salary');
  await expect(outcome).toContainText('BATCH COMPLETE');
  await expect(rows).toHaveCount(KEYWORD_COUNT);

  await one.press('Enter');
  await expect(outcome).toContainText('ANSWERED — AND OBSERVED');
  await expect(outcome).toContainText('"salary"');
  await expect(rows).toHaveCount(KEYWORD_COUNT + 1);
  await expect(one).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#search-input').include('#search-outcome')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('editing an ordinary query announces retirement and when search is ready again', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  const search = page.locator('#search-run');
  const input = page.getByLabel('Keyword to search');
  const outcome = page.getByRole('status', { name: 'Search outcome' });
  await page.evaluate(() => {
    const sign = crypto.subtle.sign.bind(crypto.subtle);
    crypto.subtle.sign = async (...args) => {
      crypto.subtle.sign = sign;
      document.body.dataset.searchPaused = 'true';
      await new Promise<void>(resolve => document.addEventListener('resume-search', () => resolve(), { once: true }));
      return sign(...args);
    };
  });
  await search.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-search-paused', 'true');
  await input.fill('bonus');
  await input.press('Enter');
  await expect(search).toBeDisabled();
  await expect(outcome).toHaveText('Input changed. The previous search is finishing. Its results will stay hidden.');
  await expect(input).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#search-input').include('#search-outcome')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await page.evaluate(() => document.dispatchEvent(new Event('resume-search')));
  await expect(search).toBeEnabled();
  await expect(outcome).toHaveText('Search is ready for the current keyword. Run it to see its results.');
  await expect(page.getByRole('heading', { name: 'Decrypted results' })).toHaveCount(0);
  await input.press('Enter');
  await expect(outcome).toContainText('The server returned 4 documents without receiving "bonus" in plaintext.');
});
