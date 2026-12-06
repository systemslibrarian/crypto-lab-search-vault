import { el } from './dom';

/** The plain-language on-ramp: zero math, before any hex appears on the page. */
export function renderIntro(): HTMLElement {
  const glossary: Array<[string, string]> = [
    [
      'Searchable symmetric encryption (SSE)',
      'A way to ask which encrypted files mention a word without sending that word in plaintext.',
    ],
    [
      'Keyword token',
      'A 32-byte value the client computes from the keyword and its secret key. The server uses it to find matching files and can recognize repeated tokens in this lesson.',
    ],
    [
      'Inverted index',
      'The lookup table a search engine keeps: for each word, the list of documents containing it. Here every entry is encrypted and every label is scrambled.',
    ],
    [
      'Access pattern',
      'Which documents came back for a query. The server sees these results and can use their patterns to infer information about the keyword.',
    ],
    [
      'Leakage',
      'Information a scheme reveals by design, on top of what it is meant to hide. SSE deliberately trades some leakage for speed.',
    ],
    [
      'Leakage-abuse attack',
      'Using the visible patterns and outside information to infer which words were searched. The evidence can leave some words ambiguous.',
    ],
    [
      'OXT conjunctive search',
      'A searchable-encryption technique for AND queries. This lesson looks up the less frequent term and uses blinded group elements to test the other term without retrieving its whole posting list.',
    ],
    [
      'Public-key encryption with keyword search (PEKS)',
      'A different role split: anyone can create a searchable tag with a recipient public key, while only that recipient can issue the keyword trapdoor the server tests.',
    ],
    [
      'Gram-based fuzzy search',
      'A typo-tolerant route that sends keyed tags for many order-preserving subsequences of one word. It can recover nearby indexed words, but the larger deterministic bundle exposes similarity and can produce candidates the client must filter.',
    ],
    [
      'Multi-user searchable encryption (MUSE)',
      'Many writers keep separately keyed indexes and authorize selected readers. A server colluding with a user can turn matching-row equality into labels for other users; a split service changes which party sees each half of that evidence.',
    ],
  ];

  return el(
    'section',
    { class: 'panel intro-panel', 'aria-labelledby': 'h-what-is-this' },
    el('span', { class: 'panel-num', text: 'START HERE' }),
    el('h2', { id: 'h-what-is-this', text: 'What is searchable encryption, and why does it matter?' }),
    el(
      'p',
      {},
      'Suppose you keep your company files on a server you do not control. Encrypting them is easy. ' +
        'Searching them is the hard part: normally the server has to read your files to find the ones mentioning "layoff", ' +
        'and reading them is exactly what you were trying to prevent.',
    ),
    el(
      'p',
      {},
      'Searchable encryption is the compromise that actually ships. You hand the server a scrambled lookup table, and when you ' +
        'want to search you send a 32-byte token instead of a word. The server finds the matching files and hands them back — ' +
        'without receiving the plaintext keyword or file contents. Repeated tokens and matching document sets can still reveal information about the query.',
    ),
    el(
      'p',
      {},
      'That sounds airtight. It is not, and the gap is the whole point of this demo: the server does see ',
      el('strong', { text: 'which documents matched' }),
      '. Across queries, the overlap of those sets can help someone infer search words. What they can infer depends ' +
        'on which patterns differ and how well their outside information matches this collection. For example, if two ' +
        'words always return the same documents, seeing those result sets alone cannot tell the words apart.',
    ),
    el(
      'p',
      {},
      'Later exhibits compare a naïve two-token AND with bounded OXT, change the roles with public-key encryption with keyword search, and place exact SSE beside a gram-based fuzzy construction. The final lesson then separates readers from writers, lets one known query propagate through an iterative-testing transcript, and compares it with a two-server split whose non-collusion boundary is visible.',
    ),
    el(
      'p',
      { class: 'honesty' },
      'Not production crypto — a teaching demo. Every value you see is real: HMAC-SHA-256 and AES-256-GCM through the ' +
        'browser’s WebCrypto, keys generated per session and never stored. What is scaled down is the corpus (24 documents, ' +
        '14 keywords), so the attack finishes while you watch.',
    ),
    el(
      'details',
      {},
      el('summary', { text: 'Glossary — the ten terms you need for the rest of the page' }),
      el(
        'dl',
        {},
        ...glossary.flatMap(([term, def]) => [
          el('dt', { text: term, style: 'font-weight:600;margin-top:.5rem' }),
          el('dd', { text: def, style: 'margin:.15rem 0 0 1rem' }),
        ]),
      ),
    ),
  );
}
