/**
 * Exhibit 2 — search, shown from both ends at once.
 *
 * The left column shows the client result. The right column shows the server
 * observations recorded by the same query in this model.
 */
import { toHex } from '../core/bytes';
import { addressFor, openDocument } from '../sse/client';
import { KEYWORDS } from '../sse/corpus';
import { tokenLabel } from '../sse/leakage';
import { badge, clear, el, labelled, panel, scrollRegion, shortHex, verdict } from './dom';
import { currentLedgerSignal, getState, onChange, resetLedger, runAllQueries, runIntegrityTrial, runSearch } from './state';
import type { QueryReplyMode } from '../sse/query-integrity';

export function renderSearch(): HTMLElement {
  const { section, body } = panel(
    'EXHIBIT 2',
    'Search it — and watch what the server learns',
    'Run a query against the honest server. It receives a token and logs repeated searches and matching document IDs. These observations can help it infer the keyword.',
  );
  section.tabIndex = -1;

  const input = el('input', {
    type: 'text',
    id: 'search-input',
    list: 'search-suggestions',
    value: 'breach',
    autocomplete: 'off',
    spellcheck: 'false',
  }) as HTMLInputElement;

  const datalist = el(
    'datalist',
    { id: 'search-suggestions' },
    ...KEYWORDS.map((w) => el('option', { value: w })),
  );

  const searchBtn = el('button', { id: 'search-run', class: 'primary', type: 'button' }, 'Search');
  const allBtn = el(
    'button',
    { id: 'search-run-all', type: 'button' },
    `Run all ${KEYWORDS.length} keywords once`,
  );
  const clearBtn = el('button', { id: 'search-clear', type: 'button' }, 'Clear the server’s log');

  const controls = el(
    'div',
    { class: 'controls' },
    labelled('Keyword to search', input),
    searchBtn,
    allBtn,
    clearBtn,
    datalist,
  );

  const clientSide = el('div', { class: 'side side-client' });
  const serverSide = el('div', { class: 'side side-server' });
  const split = el('div', { class: 'split' }, clientSide, serverSide);

  const outcome = el('div', {
    id: 'search-outcome',
    role: 'status',
    'aria-live': 'polite',
    'aria-label': 'Search outcome',
  });

  const integrityMode = el(
    'select',
    { id: 'integrity-mode' },
    el('option', { value: 'honest', text: 'Honest current answer' }),
    el('option', { value: 'omit', text: 'Omit one authentic posting' }),
    el('option', { value: 'fabricate', text: 'Fabricate one posting (a server-invented row)' }),
    el('option', { value: 'stale', text: 'Replay an older snapshot' }),
  ) as HTMLSelectElement;
  const integrityBtn = el(
    'button',
    { id: 'integrity-run', type: 'button' },
    'Test the answer',
  );
  const integrityResult = el('div', {
    id: 'integrity-result',
    role: 'status',
    'aria-live': 'polite',
    'aria-label': 'Query integrity result',
  });
  const integrityLab = el(
    'div',
    { id: 'integrity-lab' },
    el('h3', { text: 'Can the server lie about the answer?' }),
    el('p', {
      class: 'note',
      text:
        'The client checks each returned posting with its AES-GCM key. To check the complete ordered encrypted answer for a particular snapshot, the client also retains the opaque token, expected result count, snapshot ID and a SHA-256 digest. Freshness depends on obtaining a trusted current checkpoint. This is a teaching construction for one snapshot.',
    }),
    el(
      'div',
      { class: 'controls' },
      labelled('Server behavior', integrityMode),
      integrityBtn,
    ),
    integrityResult,
  );

  const ledgerSlot = el('div', { id: 'search-ledger' });

  body.append(controls, split, outcome, integrityLab, ledgerSlot);
  body.append(
    el(
      'p',
      { class: 'honesty' },
      'Real, not simulated: the server holds no client key and receives an opaque token. Observations across queries can still reveal the keyword. ' +
        'The search log is written when ordinary searches reach the document-fetch step.',
    ),
  );

  let searchVersion = 0;
  let integrityVersion = 0;
  let activeSearch: 'single' | 'batch' | null = null;
  let showingBatchOutcome = false;
  let retiredSingleSearch = false;

  function setActiveSearch(active: typeof activeSearch): void {
    activeSearch = active;
    for (const [operation, button] of [['single', searchBtn], ['batch', allBtn]] as const) {
      if (active) button.setAttribute('aria-disabled', 'true');
      else button.removeAttribute('aria-disabled');
      if (active === operation) button.setAttribute('aria-busy', 'true');
      else button.removeAttribute('aria-busy');
    }
  }

  function clearSearchResult(): void {
    showingBatchOutcome = false;
    input.removeAttribute('aria-invalid');
    input.removeAttribute('aria-describedby');
    clear(clientSide);
    clear(serverSide);
    clear(outcome);
  }

  function retireIntegrity(): void {
    integrityVersion++;
    integrityResult.textContent = 'Use “Test the answer” to check the selected keyword and server behavior.';
  }

  async function doSearch(raw: string): Promise<void> {
    const version = ++searchVersion;
    const keyword = raw.trim().toLowerCase();
    clearSearchResult();
    if (!keyword) {
      const notice = verdict('info', 'ℹ', 'NOTHING TO SEARCH', 'Type a keyword — try one of the suggestions, or a word that is not in the corpus.');
      notice.id = 'search-keyword-error';
      outcome.append(notice);
      input.setAttribute('aria-invalid', 'true');
      input.setAttribute('aria-describedby', notice.id);
      input.focus();
      return;
    }

    const { keys } = getState();
    const signal = currentLedgerSignal();
    let logged = false;
    outcome.textContent = `Searching for “${keyword}”…`;
    const evidence = await runSearch(keyword, signal).then(async ({ token, ids, documents }) => {
      logged = true;
      const probes: string[] = [];
      for (let i = 0; i <= ids.length; i++) probes.push(toHex(await addressFor(token, i)));
      const docs = await Promise.all(
        documents.map(async (d) => ({ id: d.id, ...(await openDocument(keys, d.id, d.blob)) })),
      );
      return { token, ids, docs, probes };
    }).catch(() => {
      if (!signal.aborted && version === searchVersion) {
        outcome.textContent = logged
          ? 'The server logged this query, but the client could not finish checking the results. No decrypted results are shown. Try again.'
          : 'The search did not complete. Try again.';
      }
      return null;
    });

    if (!evidence || signal.aborted || version !== searchVersion) return;
    clear(outcome);
    const { token, ids, docs, probes } = evidence;
    clientSide.append(
      el(
        'p',
        { class: 'side-title' },
        el('span', { 'aria-hidden': 'true', text: '🔑' }),
        'Client — what you know',
      ),
      el(
        'div',
        { class: 'value-row' },
        el('span', { class: 'value-label', text: 'keyword' }),
        el('span', { class: 'value-bytes', text: keyword }),
      ),
      el(
        'div',
        { class: 'value-row' },
        el('span', { class: 'value-label', text: 'token sent' }),
        el('span', { class: 'value-bytes is-token', text: toHex(token), title: toHex(token) }),
      ),
      el('h4', { text: docs.length > 0 ? 'Decrypted results' : 'No results' }),
      docs.length > 0
        ? el(
            'ul',
            { style: 'margin:.3rem 0 0;padding-left:1.1rem' },
            ...docs.map((d) =>
              el(
                'li',
                { style: 'margin:.25rem 0' },
                el('span', { class: 'mono', text: `${d.id} ` }),
                d.title,
              ),
            ),
          )
        : el('p', {
            class: 'side-note',
            text: 'The first address derived from the search token had no entry. The server returned zero postings, so the client had no posting ciphertext to authenticate.',
          }),
    );

    if (docs.length > 0) {
      clientSide.append(
        el('p', { class: 'side-note' }, badge('ok', '✓', 'every posting authenticated under AES-GCM')),
      );
    }

    serverSide.append(
      el(
        'p',
        { class: 'side-title' },
        el('span', { 'aria-hidden': 'true', text: '👁' }),
        'Server — what it observed',
      ),
      el(
        'div',
        { class: 'value-row' },
        el('span', { class: 'value-label', text: 'received' }),
        el('span', { class: 'value-bytes', text: `32 bytes: ${shortHex(toHex(token), 16)}` }),
      ),
      el(
        'div',
        { class: 'value-row' },
        el('span', { class: 'value-label', text: 'keyword' }),
        el('span', { class: 'value-bytes', text: 'No plaintext keyword received. Repeat and result patterns can support inference.' }),
      ),
      el(
        'div',
        { class: 'value-row' },
        el('span', { class: 'value-label', text: 'probes' }),
        el('span', {
          class: 'value-bytes',
          text: probes.map((p, i) => `addr_${i}=${p.slice(0, 8)}${i === probes.length - 1 ? ' (miss → stop)' : ''}`).join('\n'),
          style: 'white-space:pre-line',
        }),
      ),
      el(
        'div',
        { class: 'value-row' },
        el('span', { class: 'value-label', text: 'result size' }),
        el('span', { class: 'value-bytes', text: `${ids.length} documents` }),
      ),
      el(
        'div',
        { class: 'value-row' },
        el('span', { class: 'value-label', text: 'documents sent' }),
        el('span', { class: 'value-bytes', text: ids.length > 0 ? ids.join(', ') : '—' }),
      ),
      el('p', {
        class: 'side-note',
        text: 'That last line is the access pattern. In this direct lookup, the server sees which document IDs it sends.',
      }),
    );

    // Report what the honest-server exercise actually returned. Answer
    // completeness belongs to the separate snapshot checkpoint exercise.
    if (ids.length > 0) {
      outcome.append(
        verdict(
          'warn',
          '👁',
          'ANSWERED — AND OBSERVED',
          `The server returned ${ids.length} documents without receiving "${keyword}" in plaintext. It observed the returned IDs {${ids.join(', ')}} and can recognise the token again. The client opened the returned records. Use “Test the answer” to check completeness against the retained snapshot.`,
        ),
      );
    } else {
      outcome.append(
        verdict(
          'info',
          'ℹ',
          'NO MATCH',
          `The token’s first index probe missed, so the server returned nothing. It observed this token and a zero result count. It can recognize a repeat. The browser’s classroom vocabulary identifies "${keyword}" as outside the ${KEYWORDS.length} indexed keywords.`,
        ),
      );
    }

    renderLedger();
  }

  function renderLedger(): void {
    clear(ledgerSlot);
    const observations = getState().server.observations();
    ledgerSlot.append(el('h3', { text: `The server’s log — ${observations.length} queries observed` }));
    ledgerSlot.append(el('p', {
      class: 'note',
      text: 'This log records ordinary searches when the client requests document bodies, including empty requests after a miss. Test the answer sends a token and retrieves postings without fetching document bodies. That request reaches the server but creates no row here.',
    }));
    if (observations.length === 0) {
      ledgerSlot.append(el('p', { class: 'note', text: 'No ordinary searches logged yet.' }));
      return;
    }
    ledgerSlot.append(
      scrollRegion(
        'Server query log',
        el(
          'table',
          { class: 'data' },
          el('caption', {}, 'The log records the token and the document IDs the server supplied during ordinary searches. It contains no plaintext keyword.'),
          el(
            'thead',
            {},
            el(
              'tr',
              {},
              el('th', { scope: 'col', text: '#' }),
              el('th', { scope: 'col', text: 'token' }),
              el('th', { scope: 'col', text: 'result size' }),
              el('th', { scope: 'col', text: 'documents returned (the access pattern)' }),
            ),
          ),
          el(
            'tbody',
            {},
            ...observations
              .slice()
              .reverse()
              .map((o) =>
                el(
                  'tr',
                  {},
                  el('td', { text: String(o.seq + 1) }),
                  el('td', { class: 'mono', title: o.tokenHex, text: tokenLabel(o.tokenHex) }),
                  el('td', { text: String(o.resultSize) }),
                  el('td', { class: 'mono', text: o.resultIds.join(' ') || '—' }),
                ),
              ),
          ),
        ),
      ),
    );
  }

  integrityBtn.addEventListener('click', () => {
    void (async () => {
      const version = ++integrityVersion;
      clear(integrityResult);
      const keyword = input.value.trim().toLowerCase();
      if (!KEYWORDS.includes(keyword as (typeof KEYWORDS)[number])) {
        integrityResult.append(
          verdict(
            'info',
            'ℹ',
            'USE AN INDEXED KEYWORD',
            'The checkpoint table exists only for this snapshot’s indexed keywords. Choose one of the suggestions so the exercise has a complete answer to compare against.',
          ),
        );
        return;
      }

      const mode = integrityMode.value as QueryReplyMode;
      integrityResult.textContent = 'Checking the selected answer…';
      const trial = await runIntegrityTrial(keyword, mode).catch(() => {
        if (version === integrityVersion) {
          integrityResult.textContent = 'The answer check could not finish. Try “Test the answer” again.';
        }
        return null;
      });
      if (!trial || version !== integrityVersion) return;
      clear(integrityResult);
      const { verification, individualAuthentication, returnedIds } = trial;

      if (individualAuthentication === 'failed' && verification.reason !== 'digest-mismatch') {
        const checkpointStatus = verification.ok
          ? 'The encrypted answer matched the retained checkpoint.'
          : 'The encrypted answer also failed the retained checkpoint check.';
        integrityResult.append(
          verdict(
            'exposed',
            '✗',
            'POSTING AUTHENTICATION FAILED',
            `The client rejected the answer because it could not authenticate at least one posting. ${checkpointStatus}`,
          ),
        );
        return;
      }
      if (verification.ok) {
        integrityResult.append(
          verdict(
            'ok',
            '✓',
            'MATCHES RETAINED SNAPSHOT',
            `All ${verification.actualCount} returned postings authenticated. The complete ordered encrypted answer matched the retained checkpoint. Confirm freshness against a trusted current checkpoint.`,
          ),
        );
        return;
      }

      if (verification.reason === 'count-mismatch') {
        integrityResult.append(
          verdict(
            'warn',
            '⚠',
            'AUTHENTIC BUT INCOMPLETE',
            `The ${returnedIds.length} returned postings all passed AES-GCM authentication, but the client checkpoint expected ${verification.expectedCount}. Per-record authenticity alone did not reveal the omission; the completeness checkpoint did.`,
          ),
        );
        return;
      }

      if (verification.reason === 'stale-snapshot') {
        integrityResult.append(
          verdict(
            'warn',
            '↩',
            'AUTHENTIC BUT STALE',
            `All ${returnedIds.length} returned postings still authenticated, but the answer was labelled for a different snapshot. Freshness requires an independent current snapshot reference, not just valid ciphertexts.`,
          ),
        );
        return;
      }

      integrityResult.append(
        verdict(
          'exposed',
          '✗',
          'FABRICATED ANSWER REJECTED',
          individualAuthentication === 'failed'
            ? 'The server-invented posting failed AES-GCM authentication, and the full-answer checkpoint also disagreed. This is the easy integrity case: a row the server made up has no key behind it, and both protections detect it.'
            : 'The full-answer checkpoint disagreed with the same-size reply. The client rejected the answer.',
        ),
      );
    })();
  });

  async function searchCurrentKeyword(): Promise<void> {
    if (activeSearch) return;
    setActiveSearch('single');
    try {
      await doSearch(input.value);
    } finally {
      setActiveSearch(null);
      if (retiredSingleSearch) {
        retiredSingleSearch = false;
        outcome.textContent = 'Search is ready for the current keyword. Run it to see its results.';
      }
    }
  }

  searchBtn.addEventListener('click', () => void searchCurrentKeyword());
  input.addEventListener('input', () => {
    if (input.hasAttribute('aria-invalid') && !input.value.trim()) return;
    // Editing a draft retires a single-keyword result. A batch uses
    // the indexed vocabulary, so it keeps its own progress and result.
    if (!showingBatchOutcome && !retiredSingleSearch) {
      searchVersion++;
      clearSearchResult();
      if (activeSearch === 'single') {
        retiredSingleSearch = true;
        outcome.textContent = 'Input changed. The previous search is finishing. Its results will stay hidden.';
      }
    }
    retireIntegrity();
  });
  integrityMode.addEventListener('change', retireIntegrity);
  input.addEventListener('keydown', (e) => {
    // Enter can confirm a candidate while an input method is composing text.
    if (e.key === 'Enter' && !e.isComposing) void searchCurrentKeyword();
  });
  allBtn.addEventListener('click', () => {
    if (activeSearch) return;
    const version = ++searchVersion;
    const signal = currentLedgerSignal();
    clearSearchResult();
    showingBatchOutcome = true;
    outcome.textContent = `Searching all ${KEYWORDS.length} indexed keywords…`;
    setActiveSearch('batch');
    void runAllQueries(signal).then(() => {
      if (version === searchVersion) {
        outcome.replaceChildren(verdict('info', 'ℹ', 'BATCH COMPLETE',
          `Searched each of the ${KEYWORDS.length} indexed keywords once. The server log lists the results.`));
      }
    }).catch(() => {
      if (!signal.aborted && version === searchVersion) {
        outcome.textContent = 'The batch did not complete. Try again.';
      }
    }).finally(() => {
      setActiveSearch(null);
    });
  });
  clearBtn.addEventListener('click', () => {
    searchVersion++;
    retiredSingleSearch = false;
    clearSearchResult();
    resetLedger();
    renderLedger();
  });

  onChange(renderLedger);
  clear(clientSide);
  clientSide.append(
    el(
      'p',
      { class: 'side-title' },
      el('span', { 'aria-hidden': 'true', text: '🔑' }),
      'Client — what you know',
    ),
    el('p', { class: 'side-note', text: 'Press Search to run a real query.' }),
  );
  serverSide.append(
    el(
      'p',
      { class: 'side-title' },
      el('span', { 'aria-hidden': 'true', text: '👁' }),
      'Server — what it observed',
    ),
    el('p', { class: 'side-note', text: 'Nothing yet.' }),
  );
  integrityResult.append(
    verdict(
      'info',
      'ℹ',
      'TRY A DISHONEST SERVER',
      'Keep the keyword set to “breach”, choose a server behavior, and compare individual posting authentication with completeness and freshness.',
    ),
  );
  renderLedger();

  return section;
}
