/**
 * Exhibit 1 — the headline mechanism, stepped rather than asserted.
 *
 * Every hex string on screen is the real value the vault was built from:
 * these are `state.steps`, produced by client.ts during buildVault(), not a
 * re-enactment. Stepping reveals the saved derivation and each resulting row in setup order.
 */
import { el, clear, labelled, panel, scrollRegion, shortHex, verdict } from './dom';
import { getState } from './state';
import { IV_LENGTH, TAG_BITS } from '../core/aead';
import { utf8 } from '../core/bytes';
import { KEYWORDS, documentsFor } from '../sse/corpus';
import type { BuildStep } from '../sse/types';

export function renderBuild(): HTMLElement {
  const { section, body } = panel(
    'EXHIBIT 1',
    'Build the encrypted index',
    'Follow one keyword’s derivation from token to sealed rows. The stepper shows values already computed when the vault loaded.',
  );
  section.tabIndex = -1;

  const select = el(
    'select',
    { id: 'build-keyword', 'aria-describedby': 'build-hint' },
    ...KEYWORDS.map((w) => el('option', { value: w, text: w })),
  ) as HTMLSelectElement;
  select.value = 'breach';

  const stepBtn = el('button', { id: 'build-step', class: 'primary', type: 'button' }, 'Step');
  const allBtn = el('button', { id: 'build-all', type: 'button' }, 'Show all steps');
  const resetBtn = el('button', { id: 'build-reset', type: 'button' }, 'Reset');

  const controls = el(
    'div',
    { class: 'controls' },
    labelled('Keyword to index', select),
    stepBtn,
    allBtn,
    resetBtn,
  );

  const hint = el('p', {
    id: 'build-hint',
    class: 'note',
    text: 'During setup, the server’s index receives the two hex columns. The client sends a search token later, when it queries the index.',
  });
  const encoding = el('p', {
    class: 'note',
    text: 'In these formulas, D(s) is the UTF-8 encoding of “crypto-lab/search-vault/v1/” followed by s. ' +
      'The frame adds a four-byte big-endian byte length before its input. Keywords are UTF-8 bytes after trimming and lowercasing. ' +
      'Each posting counter is a four-byte big-endian integer before framing.',
  });

  const clientSide = el('div', { class: 'side side-client' });
  const serverSide = el('div', { class: 'side side-server' });
  const split = el('div', { class: 'split' }, clientSide, serverSide);

  const status = el('div', {
    id: 'build-status',
    role: 'status',
    'aria-live': 'polite',
    'aria-label': 'Index build progress',
  });

  const verdictSlot = el('div', { id: 'build-verdict' });

  body.append(controls, hint, encoding, split, status, verdictSlot);
  body.append(
    el(
      'details',
      { id: 'build-full-index' },
      el('summary', { text: `The server’s complete store — every row for all ${KEYWORDS.length} keywords` }),
      el('p', {
        class: 'note',
        text: 'The setup rows are shuffled. The keyword and document totals in this caption come from the classroom corpus. The index rows give the server a total row count without explicit keyword, posting group or document labels.',
      }),
      renderFullIndex(),
    ),
    el(
      'p',
      { class: 'honesty' },
      'The setup claim applies to this static index before searches. The server separately stores encrypted document bodies under document IDs and can see their sizes. ' +
        'Later searches expose token equality and which index rows the token selects. This static exhibit does not model the extra information that updates can expose.',
    ),
  );

  let cursor = 0;
  let steps: BuildStep[] = [];

  function stepsForKeyword(): BuildStep[] {
    return getState().steps.filter((s) => s.keyword === select.value);
  }

  /** Total substeps: keyword, token, posting key, then address+value per posting. */
  function totalSteps(): number {
    return 3 + steps.length * 2;
  }

  function render(): void {
    clear(clientSide);
    clear(serverSide);
    clear(verdictSlot);

    const w = select.value;
    const first = steps[0];

    clientSide.append(
      el(
        'p',
        { class: 'side-title' },
        el('span', { 'aria-hidden': 'true', text: '🔑' }),
        'Client — holds the keys',
      ),
    );

    clientSide.append(
      valueRow('keyword', w, cursor >= 1, 'plain'),
      el('p', { class: 'step-arrow', text: '↓  t = HMAC-SHA-256(K_prf, D("token") ‖ frame(keyword))' }),
      valueRow('search token t', first?.tokenHex ?? '', cursor >= 2, 'token'),
      el('p', { class: 'step-arrow', text: '↓  k = HMAC-SHA-256(K_enc, D("posting-key") ‖ frame(keyword))' }),
      valueRow('posting key k', first?.postingKeyHex ?? '', cursor >= 3, 'plain'),
      cursor >= 3
        ? el('p', {
            class: 'side-note',
            text: 'The token above is the only one of these two that ever leaves the client. The posting key stays here — it is what turns the server’s sealed rows back into document identifiers.',
          })
        : el('span'),
    );

    const built = builtPostings(cursor, steps.length);
    if (built.pending !== null) {
      const s = steps[built.pending]!;
      const showAddress = true;
      const showValue = built.valueShown;
      clientSide.append(
        el('p', { class: 'step-arrow', text: `↓  posting ${s.counter} — document ${s.docId}` }),
        el('p', { class: 'step-arrow', text: `↓  address = HMAC-SHA-256(t, D("address") ‖ frame(U32BE(${s.counter})))` }),
        valueRow(`address ${s.counter}`, s.addressHex, showAddress, 'plain'),
        el('p', {
          class: 'step-arrow',
          text: `↓  AES-256-GCM(k, "${s.docId}"), with the address bound in as associated data`,
        }),
        valueRow(`value ${s.counter}`, s.valueHex, showValue, 'plain'),
      );
      if (showValue) {
        clientSide.append(el('p', {
          class: 'side-note',
          text: `Stored value: ${IV_LENGTH}-byte IV + ${utf8(s.docId).length}-byte ciphertext + ${TAG_BITS / 8}-byte tag. ` +
            'The associated data is stored separately as the row address.',
        }));
      }
    }

    serverSide.append(
      el(
        'p',
        { class: 'side-title' },
        el('span', { 'aria-hidden': 'true', text: '🗄️' }),
        'Server — setup walkthrough',
      ),
    );
    const rows = steps.slice(0, built.stored);
    serverSide.append(
      scrollRegion(
        `Encrypted index rows shown for the selected keyword`,
        el(
          'table',
          { class: 'data' },
          el(
            'caption',
            {},
            `${rows.length} of ${steps.length} rows shown`,
          ),
          el(
            'thead',
            {},
            el(
              'tr',
              {},
              el('th', { scope: 'col', text: 'address (label)' }),
              el('th', { scope: 'col', text: 'value (sealed)' }),
            ),
          ),
          el(
            'tbody',
            {},
            ...(rows.length === 0
              ? [
                  el(
                    'tr',
                    {},
                    el('td', { colspan: '2', class: 'note', text: 'no rows shown yet' }),
                  ),
                ]
              : rows.map((s, i) =>
                  el(
                    'tr',
                    { class: i === rows.length - 1 && cursor < totalSteps() ? 'is-new' : '' },
                    el('td', { class: 'mono', title: s.addressHex, text: shortHex(s.addressHex, 10) }),
                    el('td', { class: 'mono', title: s.valueHex, text: shortHex(s.valueHex, 10) }),
                  ),
                )),
          ),
        ),
      ),
      el('p', {
        class: 'side-note',
        text: 'The walkthrough groups these rows for you. The shuffled index has no explicit grouping until a search token lets the server find its rows.',
      }),
    );

    status.textContent =
      cursor === 0
        ? `Ready to inspect "${w}" — ${steps.length} documents contain it.`
        : cursor >= totalSteps()
          ? `Done: "${w}" is indexed as ${steps.length} rows.`
          : `Step ${cursor} of ${totalSteps()}.`;

    if (cursor >= totalSteps() && steps.length > 0) {
      verdictSlot.append(
        verdict(
          'ok',
          '✓',
          'INDEXED',
          `"${w}" is indexed as ${steps.length} sealed rows. Once the server receives the search token, it uses that token to regenerate the addresses. The posting decryption key stays with the client.`,
        ),
      );
    }

    const complete = cursor >= totalSteps();
    if (complete && (document.activeElement === stepBtn || document.activeElement === allBtn)) {
      resetBtn.focus();
    }
    stepBtn.disabled = complete;
    allBtn.disabled = complete;
  }

  function reset(): void {
    steps = stepsForKeyword();
    cursor = 0;
    render();
  }

  stepBtn.addEventListener('click', () => {
    cursor = Math.min(cursor + 1, totalSteps());
    render();
  });
  allBtn.addEventListener('click', () => {
    cursor = totalSteps();
    render();
  });
  resetBtn.addEventListener('click', reset);
  select.addEventListener('change', reset);

  reset();
  return section;
}

/**
 * Which posting is being inspected, and how many sealed rows are visible.
 *
 * After the three key-derivation steps, each posting takes two more: reveal
 * its address, then reveal its sealed value and show the completed row.
 */
export function builtPostings(
  cursor: number,
  count: number,
): { stored: number; pending: number | null; valueShown: boolean } {
  if (cursor <= 3 || count === 0) return { stored: 0, pending: null, valueShown: false };
  const into = cursor - 3;
  const pending = Math.min(Math.floor((into - 1) / 2), count - 1);
  return { stored: Math.floor(into / 2), pending, valueShown: into % 2 === 0 };
}

function valueRow(
  label: string,
  value: string,
  shown: boolean,
  kind: 'plain' | 'token',
): HTMLElement {
  return el(
    'div',
    { class: `value-row${shown ? '' : ' is-pending'}` },
    el('span', { class: 'value-label', text: label }),
    el('span', {
      class: `value-bytes${kind === 'token' && shown ? ' is-token' : ''}`,
      text: shown ? value : '— hidden until its step —',
      title: shown ? value : '',
    }),
  );
}

function renderFullIndex(): HTMLElement {
  const rows = getState().server.rows();
  return scrollRegion(
    'Complete encrypted index held by the server',
    el(
      'table',
      { class: 'data' },
      el('caption', {}, `${rows.length} rows across ${KEYWORDS.length} keywords and ${new Set(KEYWORDS.flatMap((w) => documentsFor(w))).size} documents`),
      el(
        'thead',
        {},
        el(
          'tr',
          {},
          el('th', { scope: 'col', text: '#' }),
          el('th', { scope: 'col', text: 'address (label)' }),
          el('th', { scope: 'col', text: 'value (sealed)' }),
        ),
      ),
      el(
        'tbody',
        {},
        ...rows.map((r, i) =>
          el(
            'tr',
            {},
            el('td', { text: String(i + 1) }),
            el('td', { class: 'mono', text: shortHex(r.address, 12) }),
            el('td', { class: 'mono', text: shortHex(hex(r.value), 12) }),
          ),
        ),
      ),
    ),
  );
}

function hex(b: Uint8Array): string {
  let out = '';
  for (const x of b) out += x.toString(16).padStart(2, '0');
  return out;
}
