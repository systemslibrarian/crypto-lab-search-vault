/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/keyword-recovery.ts';
export const testFile = 'src/challenge/keyword-recovery.test.ts';

const contract = 'pins the numbers of the game and every value that info() gives';
const published = 'reproduces the tokens computed with OpenSSL and the overlaps computed with SQLite';
const fresh = 'is won by comparing overlaps in fresh games and never by volumes alone';
const newGame = 'chooses new keys, new document ids and new orders for every game';
const conditions = 'needs right names and a name for every query, each on its own';
const explaining = 'names the first thing that went wrong in plain words';
const reading = 'reads an answer strictly and says what to change in it';
const misuse = 'stops the game on an argument to info(), too many calls or a second answer';
const ownCopy = 'gives every call its own copy of the public numbers';
const record = 'records the right, wrong and missing names';

export const mutations = [
  // The win conditions, each removed from the win or loosened on its own.
  { name: 'wrong names are dropped from the win', owner: conditions,
    before: 'won: allRight && allNamed,',
    after: 'won: allNamed,' },
  { name: 'queries without a name are dropped from the win', owner: conditions,
    before: 'won: allRight && allNamed,',
    after: 'won: allRight,' },
  { name: 'one wrong name is allowed', owner: conditions,
    before: 'const allRight = wrong.length === 0;',
    after: 'const allRight = wrong.length <= 1;' },
  { name: 'one query without a name is allowed', owner: conditions,
    before: 'const allNamed = unnamed.length === 0;',
    after: 'const allNamed = unnamed.length <= 1;' },
  { name: 'every name counts as right', owner: conditions,
    before: 'truth).correct === 0)',
    after: 'truth).correct < 0)' },
  { name: 'the score counts names instead of right names', owner: conditions,
    before: 'recoveryRate(named.map(recovery), truth).correct;',
    after: 'recoveryRate(named.map(recovery), truth).total;' },
  { name: 'the judge pays for complete answers', owner: fresh,
    before: 'won: result.won,',
    after: 'won: result.allNamed,' },

  // The numbers of the game and what the program may see.
  { name: 'one more call to info() is allowed', owner: contract,
    before: 'export const INFO_LIMIT = 8;',
    after: 'export const INFO_LIMIT = 9;' },
  { name: 'document ids start somewhere else', owner: contract,
    before: 'export const FIRST_ID = 1_000;',
    after: 'export const FIRST_ID = 2_000;' },
  { name: 'fewer document ids are possible', owner: contract,
    before: 'export const ID_COUNT = 9_000;',
    after: 'export const ID_COUNT = 90;' },
  { name: 'info() gives the searched keyword away', owner: contract,
    before: '({ token: tokenHex, documents: [...resultIds] })',
    after: '({ token: tokenHex, documents: [...resultIds], keyword: log.truth.get(tokenHex)! })' },
  { name: 'info() hands out the volumes that the judge uses', owner: ownCopy,
    before: 'known_volumes: { ...KNOWN_VOLUMES },',
    after: 'known_volumes: KNOWN_VOLUMES as Record<string, number>,' },
  { name: 'the overlaps are shares instead of numbers', owner: published,
    before: 'Math.round(share * CORPUS.length)',
    after: 'share' },
  { name: 'every keyword has the same volume', owner: published,
    before: '[keyword, volumes[index]!]',
    after: '[keyword, volumes[0]!]' },
  { name: 'the server log misses one document of each query', owner: published,
    before: 'server.fetchDocuments(token, documentIds);',
    after: 'server.fetchDocuments(token, documentIds.slice(1));' },

  // Fresh values in every game.
  { name: 'every game has the same keys', owner: newGame,
    before: 'keys: generateKeys(),',
    after: 'keys: { kPrf: new Uint8Array(32), kEnc: new Uint8Array(32), kDoc: new Uint8Array(32) },' },
  { name: 'the document ids of the lab are kept', owner: newGame,
    before: 'id: newIds[index]!',
    after: 'id: newIds[index] ? document.id : document.id' },
  { name: 'the documents keep their order', owner: newGame,
    before: 'collection: shuffle(CORPUS).map(',
    after: 'collection: CORPUS.map(' },
  { name: 'the searches keep the order of the keyword list', owner: newGame,
    before: 'searches: shuffle([...KEYWORDS]),',
    after: 'searches: [...KEYWORDS],' },

  // Reading the answer.
  { name: 'a number is read as an empty dictionary', owner: reading,
    before: "if (typeof raw !== 'object' || raw === null",
    after: 'if (raw === undefined || raw === null' },
  { name: 'a list is accepted as an answer', owner: reading,
    before: 'raw === null || Array.isArray(raw) ||',
    after: 'raw === null ||' },
  { name: 'bytes are accepted as an answer', owner: reading,
    before: ' || raw instanceof Uint8Array) {',
    after: ') {' },
  { name: 'unknown tokens are accepted', owner: reading,
    before: 'if (!log.truth.has(token)) {',
    after: 'if (token.length === 0) {' },
  { name: 'a name of another type is accepted', owner: reading,
    before: "if (typeof name !== 'string') {",
    after: 'if (name === undefined) {' },
  { name: 'names that every JavaScript object has are accepted', owner: reading,
    before: 'if (!Object.hasOwn(KNOWN_VOLUMES, name)) {',
    after: 'if (!(name in KNOWN_VOLUMES)) {' },

  // Limits.
  { name: 'info() ignores an argument', owner: misuse,
    before: "if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');",
    after: '' },
  { name: 'info() has no limit', owner: misuse,
    before: 'publicLimit: INFO_LIMIT,',
    after: 'publicLimit: 1_000,' },

  // What the student reads afterwards.
  { name: 'the reason for a wrong name is the opposite one', owner: explaining,
    before: 'const reason = volume === returned',
    after: 'const reason = volume !== returned' },
  { name: 'a missing name is explained before a wrong one', owner: explaining,
    before: 'if (!result.allRight && wrong) {',
    after: 'if (result.allNamed && wrong) {' },
  { name: 'an empty answer is not explained', owner: explaining,
    before: 'if (result.unnamed.length === total) {',
    after: 'if (result.unnamed.length > total) {' },
  { name: 'the record counts every query as right', owner: record,
    before: 'right_names: result.right,',
    after: 'right_names: result.total,' },
  { name: 'the record leaves out the queries without a name', owner: record,
    before: 'without_a_name: result.unnamed.map(',
    after: 'without_a_name: result.unnamed.slice(1).map(' },
];
