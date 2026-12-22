/**
 * Challenge game: name the searched keyword behind every token in the server's log.
 *
 * Every game builds a new encrypted index of the lab's document collection with the lab's own
 * client code and sends 14 real searches to the lab's own server. The student receives what that
 * server wrote down (tokens and returned document ids) and exact public statistics of the
 * collection. The lab's own `recoveryRate` judges the answer. Nothing here re-implements the
 * scheme, and nothing here contacts a real server.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { toHex } from '../core/bytes';
import { recoveryRate, type Recovery } from '../sse/attack';
import { buildVault, generateKeys, openPostings, searchToken, shuffle } from '../sse/client';
import { CORPUS, KEYWORDS } from '../sse/corpus';
import { knownCooccurrence, knownCounts, tokenProfiles, type TokenProfile } from '../sse/leakage';
import { SearchServer } from '../sse/server';
import type { Document, VaultKeys } from '../sse/types';
import { randomBelow } from '../sse/uniform';

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** Document ids are `doc-1000` to `doc-9999`. */
export const FIRST_ID = 1_000;
export const ID_COUNT = 9_000;

/** What one game chooses freshly. The contents of the 24 documents stay the same. */
export interface GameChoice {
  readonly keys: VaultKeys;
  /** The lab's documents with new ids, in a new order. */
  readonly collection: readonly Document[];
  /** Every keyword once, in the order in which the client searches for them. */
  readonly searches: readonly string[];
}

/** The server's log of one game, and the answer that only the client knows. */
export interface SearchLog {
  readonly queries: readonly TokenProfile[];
  /** token (hex) -> the keyword that the client searched for */
  readonly truth: ReadonlyMap<string, string>;
}

export interface NamingEvaluation {
  /** No returned name is wrong. */
  readonly allRight: boolean;
  /** Every query in the log has a name. */
  readonly allNamed: boolean;
  readonly won: boolean;
  /** How many queries have the right name. */
  readonly right: number;
  readonly total: number;
  readonly wrong: readonly { readonly query: TokenProfile; readonly said: string; readonly searched: string }[];
  readonly unnamed: readonly { readonly query: TokenProfile; readonly searched: string }[];
}

const volumes = knownCounts(KEYWORDS, CORPUS);
/** Exact public statistics: in how many documents each keyword is. */
export const KNOWN_VOLUMES: Readonly<Record<string, number>> =
  Object.fromEntries(KEYWORDS.map((keyword, index) => [keyword, volumes[index]!]));

/** Exact public statistics: how many documents contain both keywords. The lab's table holds shares. */
export const KNOWN_OVERLAPS: Readonly<Record<string, Readonly<Record<string, number>>>> =
  Object.fromEntries(knownCooccurrence(KEYWORDS, CORPUS).map((row, index) => [
    KEYWORDS[index]!,
    Object.fromEntries(row.map((share, other) => [KEYWORDS[other]!, Math.round(share * CORPUS.length)])),
  ]));

/** New keys, new document ids, a new order of the documents and a new order of the searches. */
export function chooseGame(): GameChoice {
  const ids = new Set<string>();
  while (ids.size < CORPUS.length) ids.add(`doc-${FIRST_ID + randomBelow(ID_COUNT)}`);
  const newIds = [...ids];
  return {
    keys: generateKeys(),
    collection: shuffle(CORPUS).map((document, index) => ({ ...document, id: newIds[index]! })),
    searches: shuffle([...KEYWORDS]),
  };
}

/** Build the encrypted index, search for every keyword once, and return what the server saw. */
export async function runSearches({ keys, collection, searches }: GameChoice): Promise<SearchLog> {
  const { vault } = await buildVault(keys, [...collection]);
  const server = new SearchServer(vault);
  const truth = new Map<string, string>();
  for (const keyword of searches) {
    const token = await searchToken(keys, keyword);
    const documentIds = await openPostings(keys, keyword, await server.search(token));
    server.fetchDocuments(token, documentIds);
    truth.set(toHex(token), keyword);
  }
  return { queries: tokenProfiles(server.observations()), truth };
}

/** Check one answer against the real searches and state each win condition separately. */
export function evaluateNames(names: ReadonlyMap<string, string>, log: SearchLog): NamingEvaluation {
  const truth = new Map(log.truth);
  const named = log.queries.filter((query) => names.has(query.tokenHex));
  const recovery = ({ tokenHex }: TokenProfile): Recovery =>
    ({ tokenHex, keyword: names.get(tokenHex)!, method: 'cooccurrence', confidence: 1 });
  const searched = ({ tokenHex }: TokenProfile): string => log.truth.get(tokenHex)!;

  const right = recoveryRate(named.map(recovery), truth).correct;
  const wrong = named
    .filter((query) => recoveryRate([recovery(query)], truth).correct === 0)
    .map((query) => ({ query, said: names.get(query.tokenHex)!, searched: searched(query) }));
  const unnamed = log.queries
    .filter((query) => !names.has(query.tokenHex))
    .map((query) => ({ query, searched: searched(query) }));

  const allRight = wrong.length === 0;
  const allNamed = unnamed.length === 0;
  return { allRight, allNamed, won: allRight && allNamed, right, total: log.queries.length, wrong, unnamed };
}

const short = (tokenHex: string): string => `${tokenHex.slice(0, 8)}…`;

/** Say what happened in plain words, naming the first condition that failed. */
export function explainNames(result: NamingEvaluation): { readonly title: string; readonly detail: string } {
  const { right, total } = result;
  const score = `${right} of ${total} queries have the right name (${Math.round((100 * right) / total)}%)`;
  if (result.won) {
    return {
      title: `All ${total} queries named`,
      detail: `${score}. Your program used only the tokens, the document ids and the public numbers. It decrypted nothing.`,
    };
  }
  if (result.unnamed.length === total) {
    return {
      title: 'No names returned',
      detail: `Your dictionary is empty. Return one keyword for each of the ${total} tokens in the log.`,
    };
  }
  const wrong = result.wrong[0];
  if (!result.allRight && wrong) {
    const returned = wrong.query.resultSize;
    const volume = KNOWN_VOLUMES[wrong.said]!;
    const reason = volume === returned
      ? `Both keywords are in ${volume} documents, so the number of documents alone cannot tell them apart.`
      : `That query returned ${returned} documents, but "${wrong.said}" is in ${volume} documents.`;
    return {
      title: 'Some names are wrong',
      detail: `${score}. For example, query ${short(wrong.query.tokenHex)} was a search for "${wrong.searched}", not for "${wrong.said}". ${reason}`,
    };
  }
  const unnamed = result.unnamed[0]!;
  return {
    title: 'Some queries have no name',
    detail: `${score}, and no name is wrong. For example, query ${short(unnamed.query.tokenHex)} has no name. It was a search for "${unnamed.searched}".`,
  };
}

const quote = (text: string): string => JSON.stringify(text.slice(0, 40));

/** Read the answer strictly. A mistake in its form is an error, never a loss or a win. */
export function readNames(raw: unknown, log: SearchLog): Map<string, string> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw) || raw instanceof Uint8Array) {
    throw new Error('recover(oracle) must return a dictionary (dict) that gives a keyword for each token, for example {token: "audit"}.');
  }
  const names = new Map<string, string>();
  for (const [token, name] of Object.entries(raw as Record<string, unknown>)) {
    if (!log.truth.has(token)) {
      throw new Error(`${quote(token)} is not a token in this game's log. Use the text in query["token"] without any change.`);
    }
    if (typeof name !== 'string') {
      throw new Error(`The name for query ${short(token)} must be text (str), for example "audit".`);
    }
    if (!Object.hasOwn(KNOWN_VOLUMES, name)) {
      throw new Error(`${quote(name)} is not one of the ${KEYWORDS.length} keywords. Use a key of info["known_volumes"] without any change.`);
    }
    names.set(token, name);
  }
  return names;
}

export interface KeywordRecoveryOptions {
  /** Fixed values for tests. Real games always choose new ones. */
  readonly choice?: GameChoice;
}

/** One fresh game for the browser Challenge. */
export async function createKeywordRecoveryChallenge(
  options: KeywordRecoveryOptions = {},
): Promise<StudentGame<Map<string, string>>> {
  const log = await runSearches(options.choice ?? chooseGame());

  return createBudgetedGame<Map<string, string>>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return {
            queries: log.queries.map(({ tokenHex, resultIds }) => ({ token: tokenHex, documents: [...resultIds] })),
            known_volumes: { ...KNOWN_VOLUMES },
            known_overlaps: Object.fromEntries(
              Object.entries(KNOWN_OVERLAPS).map(([keyword, row]) => [keyword, { ...row }]),
            ),
          };
        },
      },
    },
    parseResult: (raw) => readNames(raw, log),
    judge(names: Map<string, string>): KitJudgement {
      const result = evaluateNames(names, log);
      return {
        won: result.won,
        ...explainNames(result),
        record: {
          exercise: 'keyword-recovery',
          queries: result.total,
          right_names: result.right,
          wrong_names: result.wrong.map(({ query, said, searched }) => ({ token: query.tokenHex, your_name: said, searched })),
          without_a_name: result.unnamed.map(({ query, searched }) => ({ token: query.tokenHex, searched })),
        },
      };
    },
  });
}
