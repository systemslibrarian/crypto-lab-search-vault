import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { StudentGame, StudentOutcome } from 'crypto-lab-hidden-bit/experiments';
import { beforeAll, describe, expect, it } from 'vitest';

import { fromHex } from '../core/bytes';
import { CORPUS, KEYWORDS } from '../sse/corpus';
import {
  FIRST_ID,
  ID_COUNT,
  INFO_LIMIT,
  KNOWN_OVERLAPS,
  KNOWN_VOLUMES,
  chooseGame,
  createKeywordRecoveryChallenge,
  evaluateNames,
  explainNames,
  readNames,
  runSearches,
  type GameChoice,
  type SearchLog,
} from './keyword-recovery';

const kitFile = (path: string): string =>
  readFileSync(new URL(`../../python/${path}`, import.meta.url), 'utf8');

interface Info {
  queries: { token: string; documents: string[] }[];
  known_volumes: Record<string, number>;
  known_overlaps: Record<string, Record<string, number>>;
}
type Answer = Record<string, string>;

/** One game computed with the OpenSSL command line and SQLite. */
const fixture = JSON.parse(kitFile('fixtures/keyword-recovery.json')) as Info & {
  rfc4231_case_2: { key_hex: string; data: string; hmac_sha256_hex: string };
  key_hex: string;
  collection: { id: string; keywords: string[] }[];
  searches: string[];
  right_answer: Answer;
  assignments_that_fit_the_volumes: number;
  assignments_that_also_fit_the_overlaps: number;
  average_right_names_from_volumes_only: number;
};
const fixtureChoice: GameChoice = {
  keys: { kPrf: fromHex(fixture.key_hex), kEnc: new Uint8Array(32).fill(1), kDoc: new Uint8Array(32).fill(2) },
  collection: fixture.collection.map((document) => ({ ...document, title: 'title', body: 'body' })),
  searches: fixture.searches,
};
const tokens = Object.keys(fixture.right_answer);
const tokenOf = (keyword: string): string => tokens.find((token) => fixture.right_answer[token] === keyword)!;
const named = (changes: Answer = {}): Map<string, string> =>
  new Map(Object.entries({ ...fixture.right_answer, ...changes }));

const info = async (game: StudentGame<Map<string, string>>): Promise<Info> =>
  await game.oracles['info']!(null) as unknown as Info;
const finish = (game: StudentGame<Map<string, string>>, answer: unknown): Promise<StudentOutcome> =>
  Promise.resolve(game.finish(game.parseResult(answer)));
async function play(attack: (given: Info) => Answer): Promise<StudentOutcome> {
  const game = await createKeywordRecoveryChallenge();
  return finish(game, attack(await info(game)));
}

/** The count attack: a name fits when its volume fits and, if used, its overlaps with named queries fit. */
function countAttack(given: Info, useOverlaps: boolean): Answer {
  const documents = new Map(given.queries.map((query) => [query.token, new Set(query.documents)]));
  const names: Answer = {};
  for (let before = -1; before !== Object.keys(names).length;) {
    before = Object.keys(names).length;
    for (const [token, returned] of documents) {
      if (names[token]) continue;
      const fits = Object.keys(given.known_volumes).filter((keyword) =>
        !Object.values(names).includes(keyword)
        && given.known_volumes[keyword] === returned.size
        && (!useOverlaps || Object.entries(names).every(([other, name]) =>
          [...returned].filter((id) => documents.get(other)!.has(id)).length === given.known_overlaps[keyword]![name])));
      if (fits.length === 1) names[token] = fits[0]!;
    }
  }
  return names;
}

function permutations<T>(items: readonly T[]): T[][] {
  if (items.length < 2) return [[...items]];
  return items.flatMap((item, index) =>
    permutations([...items.slice(0, index), ...items.slice(index + 1)]).map((rest) => [item, ...rest]));
}

// Every game encrypts a complete index, so these tests need more than the usual 5 seconds on a busy machine.
describe('Keyword recovery Challenge', { timeout: 60_000 }, () => {
  let log: SearchLog;
  beforeAll(async () => { log = await runSearches(fixtureChoice); }, 60_000);

  it('pins the numbers of the game and every value that info() gives', async () => {
    expect({ INFO_LIMIT, FIRST_ID, ID_COUNT }).toEqual({ INFO_LIMIT: 8, FIRST_ID: 1000, ID_COUNT: 9000 });
    expect([CORPUS.length, KEYWORDS.length]).toEqual([24, 14]);
    const given = await info(await createKeywordRecoveryChallenge({ choice: fixtureChoice }));
    expect(given).toEqual({
      queries: fixture.queries,
      known_volumes: fixture.known_volumes,
      known_overlaps: fixture.known_overlaps,
    });
    // The keywords come in the lab's fixed order, so their order says nothing about the searches.
    expect(Object.keys(given.known_volumes)).toEqual([...KEYWORDS]);
    expect(Object.keys(given.known_overlaps)).toEqual([...KEYWORDS]);
  });

  it('reproduces the tokens computed with OpenSSL and the overlaps computed with SQLite', async () => {
    const { key_hex, data, hmac_sha256_hex } = fixture.rfc4231_case_2;
    expect(createHmac('sha256', Buffer.from(key_hex, 'hex')).update(data).digest('hex')).toBe(hmac_sha256_hex);

    expect(Object.fromEntries(log.truth)).toEqual(fixture.right_answer);
    expect(log.queries.map(({ tokenHex, resultIds }) => ({ token: tokenHex, documents: resultIds }))).toEqual(fixture.queries);
    expect(KNOWN_VOLUMES).toEqual(fixture.known_volumes);
    expect(KNOWN_OVERLAPS).toEqual(fixture.known_overlaps);

    const game = await createKeywordRecoveryChallenge({ choice: fixtureChoice });
    expect(await finish(game, fixture.right_answer)).toMatchObject({ won: true, title: 'All 14 queries named' });
  });

  it('gives the Python kit the same document collection', () => {
    const lines = kitFile('labkit/collection.txt').split('\n').filter((line) => line && !line.startsWith('#'));
    expect(lines.map((line) => line.split(' '))).toEqual(CORPUS.map((document) => document.keywords));
  });

  it('leaves 17,280 assignments when only volumes are compared, and one when overlaps are compared too', () => {
    const groups = new Map<number, string[]>();
    for (const keyword of KEYWORDS) {
      const volume = KNOWN_VOLUMES[keyword]!;
      groups.set(volume, [...(groups.get(volume) ?? []), keyword]);
    }
    // Checked first: larger groups would make the list below far too long.
    expect([...groups.values()].map((group) => group.length).sort()).toEqual([1, 1, 3, 4, 5]);
    let assignments: Answer[] = [{}];
    for (const group of groups.values()) {
      const orders = permutations(group);
      assignments = assignments.flatMap((start) => orders.map((order) =>
        ({ ...start, ...Object.fromEntries(group.map((keyword, index) => [keyword, order[index]!])) })));
    }
    expect(assignments).toHaveLength(17_280);
    expect(assignments).toHaveLength(fixture.assignments_that_fit_the_volumes);
    const right = assignments.reduce((sum, one) => sum + KEYWORDS.filter((keyword) => one[keyword] === keyword).length, 0);
    expect(right / assignments.length).toBe(5);
    expect(fixture.average_right_names_from_volumes_only).toBe(5);

    const fitting = assignments.filter((one) => KEYWORDS.every((a) => KEYWORDS.every((b) =>
      KNOWN_OVERLAPS[a]![b] === KNOWN_OVERLAPS[one[a]!]![one[b]!])));
    expect(fitting).toHaveLength(fixture.assignments_that_also_fit_the_overlaps);
    expect(fitting).toEqual([Object.fromEntries(KEYWORDS.map((keyword) => [keyword, keyword]))]);
  });

  it('is won by comparing overlaps in fresh games and never by volumes alone', async () => {
    // Each of these results is certain in every game, so a few games are enough.
    for (let trial = 0; trial < 3; trial += 1) {
      const outcome = await play((given) => countAttack(given, true));
      expect(outcome).toMatchObject({ won: true, title: 'All 14 queries named' });

      // Without overlaps only the two keywords with a volume of their own are certain.
      const volumesOnly = await play((given) => countAttack(given, false));
      expect(volumesOnly).toMatchObject({ won: false, title: 'Some queries have no name' });
      expect(volumesOnly.detail).toContain('2 of 14 queries have the right name (14%)');

      // Moving the names one place inside every group with equal volumes gives a wrong answer for certain.
      const moved = await play((given) => Object.fromEntries(Object.entries(countAttack(given, true)).map(([token, name]) => {
        const group = KEYWORDS.filter((keyword) => given.known_volumes[keyword] === given.known_volumes[name]);
        return [token, group[(group.indexOf(name as (typeof KEYWORDS)[number]) + 1) % group.length]!];
      })));
      expect(moved).toMatchObject({ won: false, title: 'Some names are wrong' });
      expect(moved.detail).toContain('2 of 14 queries have the right name (14%)');
    }
  });

  it('chooses new keys, new document ids and new orders for every game', async () => {
    const choices = Array.from({ length: 200 }, () => chooseGame());
    const ids = new Set<number>();
    for (const { collection, searches } of choices) {
      expect(new Set(collection.map(({ id }) => id)).size).toBe(24);
      expect([...searches].sort()).toEqual([...KEYWORDS].sort());
      expect(collection.map(({ title }) => title).sort()).toEqual(CORPUS.map(({ title }) => title).sort());
      for (const document of collection) {
        expect(document.id).toMatch(/^doc-[1-9]\d{3}$/);
        ids.add(Number(document.id.slice(4)));
        const original = CORPUS.find(({ title }) => title === document.title)!;
        expect(document.keywords).toEqual(original.keywords);
      }
    }
    // 4,800 draws from 9,000 ids reach about 3,700 different ids and both ends of the range.
    expect(ids.size).toBeGreaterThan(3_000);
    expect(Math.min(...ids)).toBeLessThan(1_100);
    expect(Math.max(...ids)).toBeGreaterThan(9_900);
    for (const part of [
      choices.map(({ keys }) => Buffer.from(keys.kPrf).toString('hex')),
      choices.map(({ searches }) => searches.join()),
      choices.map(({ collection }) => collection.map(({ title }) => title).join()),
    ]) expect(new Set(part).size).toBe(200);
    // Every keyword comes first sooner or later, so the first query is not always the same keyword.
    expect(new Set(choices.map(({ searches }) => searches[0])).size).toBeGreaterThan(8);

    const [first, second] = [await runSearches(choices[0]!), await runSearches(choices[1]!)];
    expect([...first.truth.values()]).toEqual(choices[0]!.searches);
    for (const token of first.truth.keys()) expect(second.truth.has(token)).toBe(false);
  });

  it('needs right names and a name for every query, each on its own', () => {
    const state = (names: Map<string, string>) => {
      const { allRight, allNamed, won, right, total } = evaluateNames(names, log);
      return { allRight, allNamed, won, right, total };
    };
    expect(state(named())).toEqual({ allRight: true, allNamed: true, won: true, right: 14, total: 14 });
    for (const token of tokens) {
      const oneMissing = named();
      oneMissing.delete(token);
      expect(state(oneMissing)).toEqual({ allRight: true, allNamed: false, won: false, right: 13, total: 14 });
      const other = fixture.right_answer[token] === 'audit' ? 'bonus' : 'audit';
      expect(state(named({ [token]: other }))).toEqual({ allRight: false, allNamed: true, won: false, right: 13, total: 14 });
    }
    // Two keywords with the same volume, exchanged.
    const exchanged = named({ [tokenOf('layoff')]: 'merger', [tokenOf('merger')]: 'layoff' });
    expect(state(exchanged)).toEqual({ allRight: false, allNamed: true, won: false, right: 12, total: 14 });
    expect(state(new Map())).toEqual({ allRight: true, allNamed: false, won: false, right: 0, total: 14 });
  });

  it('names the first thing that went wrong in plain words', () => {
    const say = (names: Map<string, string>) => explainNames(evaluateNames(names, log));
    const short = (keyword: string) => `${tokenOf(keyword).slice(0, 8)}…`;

    expect(say(named())).toEqual({
      title: 'All 14 queries named',
      detail: '14 of 14 queries have the right name (100%). Your program used only the tokens, the document ids and the public numbers. It decrypted nothing.',
    });
    expect(say(new Map())).toEqual({
      title: 'No names returned',
      detail: 'Your dictionary is empty. Return one keyword for each of the 14 tokens in the log.',
    });
    expect(say(named({ [tokenOf('layoff')]: 'merger' }))).toEqual({
      title: 'Some names are wrong',
      detail: `13 of 14 queries have the right name (93%). For example, query ${short('layoff')} was a search for "layoff", not for "merger". Both keywords are in 4 documents, so the number of documents alone cannot tell them apart.`,
    });
    expect(say(named({ [tokenOf('audit')]: 'harassment' }))).toEqual({
      title: 'Some names are wrong',
      detail: `13 of 14 queries have the right name (93%). For example, query ${short('audit')} was a search for "audit", not for "harassment". That query returned 6 documents, but "harassment" is in 2 documents.`,
    });
    const missing = named();
    missing.delete(tokenOf('patent'));
    expect(say(missing)).toEqual({
      title: 'Some queries have no name',
      detail: `13 of 14 queries have the right name (93%), and no name is wrong. For example, query ${short('patent')} has no name. It was a search for "patent".`,
    });
    // A wrong name is explained before a missing one, and the first query in the log comes first.
    const both = named({ [tokenOf('salary')]: 'audit', [tokenOf('breach')]: 'bonus' });
    both.delete(tokenOf('patent'));
    expect(say(both).title).toBe('Some names are wrong');
    expect(say(both).detail).toContain(`query ${short('breach')} was a search for "breach"`);
  });

  it('reads an answer strictly and says what to change in it', () => {
    const token = tokens[0]!;
    for (const wrong of [null, undefined, 7, true, 'audit', [], [token, 'audit'], new Uint8Array(4)]) {
      expect(() => readNames(wrong, log)).toThrow('recover(oracle) must return a dictionary (dict)');
    }
    for (const key of ['', 'audit', token.slice(0, 8), token.toUpperCase(), ` ${token}`, 'toString']) {
      expect(() => readNames({ ...fixture.right_answer, [key]: 'audit' }, log), key)
        .toThrow(`${JSON.stringify(key.slice(0, 40))} is not a token in this game's log`);
    }
    for (const value of [null, 7, ['audit'], new TextEncoder().encode('audit')]) {
      expect(() => readNames({ [token]: value }, log)).toThrow(`The name for query ${token.slice(0, 8)}… must be text (str)`);
    }
    for (const value of ['', 'Audit', 'audit ', 'payroll', 'toString', '__proto__']) {
      expect(() => readNames({ [token]: value }, log), value)
        .toThrow(`${JSON.stringify(value)} is not one of the 14 keywords`);
    }
    expect(readNames({}, log)).toEqual(new Map());
    expect(readNames(fixture.right_answer, log)).toEqual(named());
  });

  it('stops the game on an argument to info(), too many calls or a second answer', async () => {
    const start = () => createKeywordRecoveryChallenge({ choice: fixtureChoice });
    for (const nothing of [null, undefined, []]) await expect((await start()).oracles['info']!(nothing)).resolves.toBeTruthy();
    for (const something of ['audit', 0, false, [null], {}]) {
      await expect((await start()).oracles['info']!(something)).rejects.toThrow('nothing between the parentheses');
    }
    const game = await start();
    for (let call = 0; call < 8; call += 1) await info(game);
    await expect(info(game)).rejects.toThrow('at most 8 calls');

    const finished = await start();
    await finish(finished, {});
    await expect(async () => finish(finished, fixture.right_answer)).rejects.toThrow();
    await expect(info(finished)).rejects.toThrow();
  });

  it('gives every call its own copy of the public numbers', async () => {
    const game = await createKeywordRecoveryChallenge({ choice: fixtureChoice });
    const given = await info(game);
    given.queries[0]!.documents.length = 0;
    given.known_volumes['audit'] = 0;
    given.known_overlaps['audit']!['bonus'] = 99;
    expect(await info(game)).toEqual({
      queries: fixture.queries, known_volumes: fixture.known_volumes, known_overlaps: fixture.known_overlaps,
    });
  });

  it('records the right, wrong and missing names', async () => {
    const answer: Answer = { ...fixture.right_answer, [tokenOf('layoff')]: 'merger' };
    delete answer[tokenOf('patent')];
    const outcome = await finish(await createKeywordRecoveryChallenge({ choice: fixtureChoice }), answer);
    expect(outcome.won).toBe(false);
    expect(outcome.record).toMatchObject({
      exercise: 'keyword-recovery',
      queries: 14,
      right_names: 12,
      wrong_names: [{ token: tokenOf('layoff'), your_name: 'merger', searched: 'layoff' }],
      without_a_name: [{ token: tokenOf('patent'), searched: 'patent' }],
    });
  });
});
