/**
 * Exhibit 6 — where SSE sits between doing nothing and doing everything.
 *
 * The SSE latency column is measured here, in this browser, on this vault.
 * ORAM and FHE are qualitative comparisons. This demo runs neither.
 */
import { KEYWORDS } from '../sse/corpus';
import { el, panel, scrollRegion, verdict } from './dom';
import { currentLedgerSignal, vaultSearchActivity, onChange, runSearch } from './state';

export function renderCompare(): HTMLElement {
  const { section, body } = panel(
    'EXHIBIT 6',
    'SSE, ORAM, FHE — what each one costs and what each one hides',
    'Three approaches to private database access. Their costs and what they reveal depend on the construction, workload and threat model.',
  );
  section.tabIndex = -1;

  const measureBtn = el(
    'button',
    { id: 'compare-measure', class: 'primary', type: 'button' },
    'Time 50 real searches in this browser',
  );
  const controls = el('div', { class: 'controls' }, measureBtn);

  const measurement = el('div', {
    id: 'compare-measurement',
    role: 'status',
    'aria-live': 'polite',
    'aria-label': 'Measured search latency',
  });

  const rows: Array<[string, string, string, string]> = [
    [
      'What the server learns per query',
      'The search token (linkable across repeats), the result size, and the opaque identifiers of the fetched documents. The server does not receive the decrypted titles or bodies.',
      'Path ORAM hides which logical address was accessed in its server model. Access count and timing can remain visible.',
      'FHE protects the encrypted values. The evaluator can still see metadata such as when it runs, ciphertext sizes and the public computation it applies.',
    ],
    [
      'Work per query',
      'One index probe per matching posting plus one final miss, followed by a fetch of the matching documents. A zero-match search still probes once.',
      'One Path ORAM tree access reads and rewrites a root-to-leaf path. If the position map is itself stored in ORAM, looking up a position adds accesses.',
      'An encrypted full scan touches every record. This is one search design. Other private-query designs use different assumptions and can have lower online work.',
    ],
    [
      'Round trips',
      'The simulation performs a token lookup followed by a document retrieval. It makes no network requests for the search.',
      'The basic Path ORAM access reads the path, then writes it back. Round-trip counts depend on the implementation and how the position map is stored.',
      'A simple evaluation can use one request and reply. Ciphertext size depends on the scheme and parameters.',
    ],
    [
      'Client state',
      'Session keys for ordinary search. The separate integrity check also keeps a checkpoint for each indexed query.',
      'The basic client keeps a stash and a position map with one entry per block. A recursive design can store the map in smaller ORAMs and reduce client storage.',
      'Depends on the protocol. The party decrypting the result keeps a secret key.',
    ],
    [
      'Where it breaks',
      'Repeated tokens and overlapping result identifiers can support inference.',
      'Path ORAM compares logical request sequences of equal length. The definition leaves request timing and the number of requests outside that protection.',
      'Cost depends on the evaluated circuit and parameters. Ordinary correctness assumes honest evaluation.',
    ],
  ];

  body.append(
    controls,
    measurement,
    scrollRegion(
      'Comparison of SSE, ORAM and FHE for database search',
      el(
        'table',
        { class: 'data' },
        el(
          'caption',
          {},
          'Qualitative comparison. The timer measures only the SSE workload in this browser.',
        ),
        el(
          'thead',
          {},
          el(
            'tr',
            {},
            el('th', { scope: 'col', text: 'Comparison criterion' }),
            el('th', { scope: 'col', text: 'SSE (this demo)' }),
            el('th', { scope: 'col', text: 'Path ORAM (example)' }),
            el('th', { scope: 'col', text: 'FHE' }),
          ),
        ),
        el(
          'tbody',
          {},
          ...rows.map(([label, sse, oram, fhe]) =>
            el(
              'tr',
              {},
              el('th', { scope: 'row', text: label }),
              el('td', { text: sse }),
              el('td', { text: oram }),
              el('td', { text: fhe }),
            ),
          ),
        ),
      ),
    ),
  );

  body.append(
    el(
      'p',
      { class: 'honesty' },
      'There is no shared measured baseline in this exhibit. Costs depend on the scheme, parameters and workload. Explore ',
      el('a', { href: 'https://systemslibrarian.github.io/crypto-lab-oram-vault/' }, 'ORAM Vault'),
      ' and ',
      el('a', { href: 'https://systemslibrarian.github.io/crypto-lab-fhe-arena/' }, 'FHE Arena'),
      ' for separate, construction-specific demonstrations.',
    ),
    el(
      'p',
      { class: 'honesty' },
      'SSE uses index lookups and exposes search and result patterns. ORAM hides logical addresses by reshaping storage accesses. FHE lets a server compute on encrypted values while the application determines which metadata it exposes.',
    ),
  );

  let completedBatch: AbortSignal | undefined;
  let timing = false;
  onChange(() => {
    if (!completedBatch?.aborted) return;
    completedBatch = undefined;
    measurement.textContent = 'The server log was cleared. Run a new timing batch to measure the new log.';
  });

  measureBtn.addEventListener('click', async () => {
    if (timing) return;
    const runs = 50;
    const signal = currentLedgerSignal();
    completedBatch = undefined;
    const initialActivity = vaultSearchActivity();
    if (initialActivity.inProgress > 0) {
      measurement.textContent = 'Another search is running. Wait for it to finish, then start the timing batch.';
      return;
    }
    timing = true;
    measureBtn.setAttribute('aria-disabled', 'true');
    measureBtn.setAttribute('aria-busy', 'true');
    measurement.textContent = 'Timing 50 searches. Please wait.';
    try {
      const started = performance.now();
      for (let i = 0; i < runs; i++) {
        await runSearch(KEYWORDS[i % KEYWORDS.length]!, signal);
      }
      signal.throwIfAborted();
      const total = performance.now() - started;
      completedBatch = signal;
      if (vaultSearchActivity().starts - initialActivity.starts !== runs) {
        measurement.textContent = 'Another search overlapped this batch. The 50 timing searches remain in the server log. The separate answer check can overlap without adding a log row. Run the timer again for a new measurement.';
        return;
      }
      measurement.replaceChildren(
        verdict(
          'info',
          '⏱',
          `${(total / runs).toFixed(2)} MS PER SEARCH`,
          `${runs} real searches — token derivation, index probing, AES-GCM posting decryption and a local read of sealed document bodies — in ${total.toFixed(0)} ms total, in this browser. The workload cycles through ${KEYWORDS.length} keywords in order. ` +
            'The mean includes in-page log updates. Body decryption and the separate completeness check are outside this timing. There is no plaintext timing for comparison. The 50 queries were recorded in the server’s log.',
        ),
      );
    } catch {
      measurement.textContent = signal.aborted
        ? 'The timing batch ended when the server log was cleared.'
        : 'The timing batch did not complete. Run it again for a new measurement.';
    } finally {
      timing = false;
      measureBtn.removeAttribute('aria-disabled');
      measureBtn.removeAttribute('aria-busy');
    }
  });

  return section;
}
