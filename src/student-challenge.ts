import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import solution from '../python/solutions/keyword_recovery.py?raw';
import starter from '../python/starters/keyword_recovery.py?raw';
import { INFO_LIMIT, createKeywordRecoveryChallenge } from './challenge/keyword-recovery';
import { CORPUS, KEYWORDS } from './sse/corpus';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return {}; }';

const API_HINT =
  'def recover(oracle) -> dict[str, str]. Call oracle.info() with nothing between the parentheses. It returns a dictionary with three parts. "queries" is a list with one dictionary for each search: "token" is a text, and "documents" is a list of document ids. "known_volumes" gives a number for each keyword. "known_overlaps" gives a number for each pair of keywords: known_overlaps["audit"]["breach"] is 2. Return a dictionary with one keyword for each token.';

const QUICK_REFERENCE =
  'In this lab, <code>recover(oracle)</code> returns a dictionary with one keyword for each token, for example <code>names[token] = "audit"</code> for one query and <code>return names</code> at the end. <code>set(a) &amp; set(b)</code> holds what two lists have in common, and <code>len(...)</code> counts it.';

export const keywordRecovery: StudentExercise<Map<string, string>> = {
  id: 'keyword-recovery',
  label: 'Name the keyword behind every token',
  description:
    'You are the server. The client searches for each of the 14 keywords once, in a random order. For every search, also called a query, you see a token, which looks like random text, and the ids of the documents that you return. You also know public numbers about the keywords.',
  inputHint:
    'Return a dictionary (dict) with all 14 tokens as keys and one keyword (text) for each token. A dictionary with fewer tokens is allowed, but it does not win.',
  apiHint: API_HINT,
  metric: {
    kind: 'recovery',
    explanation:
      'Success is the share of fresh games in which your program gave all 14 queries the right keyword. The result is about the 24 invented documents of this lab and about exact public numbers. It does not say how well the attack works on real data, where an attacker often has only estimates.',
  },
  card: {
    construction:
      'The encrypted search index from Exhibits 1 and 2. A token is HMAC-SHA-256 of the keyword under the client’s secret key. The index entries and the documents are encrypted with AES-256-GCM. The same keyword gives the same token, and the server sees which documents it returns.',
    game:
      'Name the keyword behind each of the 14 tokens. You win when no name is wrong and no query is left without a name. The result also says how many of the 14 names are right.',
    budget: `oracle.info() is free, up to ${INFO_LIMIT} calls in one game. You give one answer.`,
    predict:
      'Before you write code, decide how many of the 14 queries a program can name for certain when it only counts the documents of each query.',
    notes: [
      'The volume of a keyword is the number of documents that contain it. The volume of a query is the number of documents that it returns.',
      'The overlap of two keywords is the number of documents that contain both. The overlap of two queries is the number of documents that both return.',
      'Four keywords have the volume 3, five have the volume 4, and three have the volume 5. A program that uses only volumes has to guess inside these groups. It names 5 of the 14 queries correctly on average, and it wins about 1 game in 17,280.',
      'The public numbers are exact in this game. That is the best case for the attacker.',
    ],
    links: [
      {
        href: 'https://doi.org/10.1145/2810103.2813700',
        label: 'Cash, Grubbs, Perry and Ristenpart (2015): Leakage-Abuse Attacks Against Searchable Encryption',
      },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: 'Start with the clear volumes, then compare overlaps',
    prediction:
      'Every fresh game is won: 100% success. The same program without the overlap test names only 2 of the 14 queries and never wins.',
    explanation:
      'Only one keyword is in 6 documents and only one is in 2 documents, so the volume names these two queries for certain. Each query with a name then helps you to name the others. Take a named query and a query without a name, and count the documents that both return. The keyword that you are looking for must have the same overlap with the keyword that you already know. For example, five keywords are in 4 documents, but only “breach” shares 2 documents with “audit”. Every new name gives one more test, until all 14 queries have a name. This is the count attack from the linked paper. Exhibit 4 runs only the first step of this attack, the volumes. For the other names, Exhibit 4 uses a different method, the IKK attack. It tries many ways to assign the keywords and keeps the one whose overlaps fit best. Encryption does not stop this attack, because the program never looks at a ciphertext. The server must not learn which documents belong to a query. Exhibit 6 describes methods for that and what they cost. This lab has no running version of them. When the server learns only the volumes, two queries still get a name, and the rest is a guess with 17,280 equally likely answers.',
  },
  createGame: () => createKeywordRecoveryChallenge(),
};

export function mountSearchVaultChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [keywordRecovery],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Find out what somebody searched for, when you see only which documents were returned.',
    intro:
      `In this lab, the server stores ${CORPUS.length} encrypted documents and answers searches without seeing the keyword. But it sees which documents it returns. In Exhibit 5 you can name searches by hand. Now write a Python program that does this for all ${KEYWORDS.length} keywords, and measure how often it is completely right.`,
    rules:
      'Every game makes new keys, new document ids and a new order of the documents and the searches. So a token from one game tells you nothing about the next game. You win when all 14 queries have the right keyword. An exception, a wrong return type, a word that is not a keyword or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new log. Your Python and the lab both run inside this page, and no real server is contacted. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received in the last game, and why it won or lost. The exported file holds the same game and also lists its wrong names and its queries without a name.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Do Exhibit 5 by hand first. Write down which token you named first, and why.',
        'Write a program that uses only volumes. When several keywords fit, it takes the first one that is not used yet. Press “Step one” five times: each time it plays one game. Note how many of the 14 names are right.',
        'Compare the average with the expected 5 of 14. Explain why such a program almost never wins.',
        'Add the overlaps. Run 20 games with each of the two programs and compare the success rates.',
        'Discuss what the server must not see to stop your program, and what it would still learn from the volumes.',
      ],
      handIn: 'Hand in your two programs, the exported results and two or three sentences that answer the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'search-vault-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'search-vault-challenge.json',
    onMount: (mounted) => {
      const download = mounted.querySelector('#student-python-kit');
      if (!download) return;
      const notice = document.createElement('p');
      notice.id = 'student-native-kit-notice';
      notice.className = 'field-hint';
      notice.textContent = 'Native Python kit: Run only your own or trusted Python files. The kit runs them with your local account’s permissions.';
      download.before(notice);
      mounted.querySelectorAll('#student-python-kit a, #student-python-fallback a').forEach(link => {
        const descriptions = link.getAttribute('aria-describedby')?.split(/\s+/).filter(Boolean) ?? [];
        link.setAttribute('aria-describedby', [...descriptions, notice.id].join(' '));
      });
      // The shared quick reference says that recover() returns bytes. In this lab it returns a dictionary.
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('serialized bytes')) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes('byte format on the card')) item.remove();
      }
      // The shared panel gives the box with the printed text the same name as the section around
      // it. A screen reader would list two equal regions, so the box gets a name of its own.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text');
    },
  });
}
