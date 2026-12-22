"""The Search Vault game: an encrypted search index, its server's log, and exact public statistics.

The client searches for each of 14 keywords once. For every search the server sees a token, which
looks like random text, and the documents that it returns. You are the server. Name the keyword
behind every token.

This file is a separate Python version of the game on the page. It uses only the Python standard
library. The tokens and the addresses in the index are real HMAC-SHA-256 values, made as on the
page. The page also encrypts the entries of the index and the documents with AES-256-GCM. That part
is left out here, because your program never receives a ciphertext.
"""

import hashlib
import hmac
import json
import secrets
from collections import namedtuple
from pathlib import Path

EXERCISES = ("keyword-recovery",)
KEYWORDS = (
    "acquisition", "audit", "bonus", "breach", "contract", "harassment", "invoice",
    "layoff", "lawsuit", "merger", "patent", "resign", "salary", "subpoena",
)
# The keywords of each of the 24 documents.
COLLECTION = tuple(
    tuple(line.split())
    for line in (Path(__file__).parent / "labkit" / "collection.txt").read_text(encoding="utf-8").splitlines()
    if line and not line.startswith("#")
)
KNOWN_OVERLAPS = {
    one: {other: sum(one in document and other in document for document in COLLECTION) for other in KEYWORDS}
    for one in KEYWORDS
}
KNOWN_VOLUMES = {keyword: KNOWN_OVERLAPS[keyword][keyword] for keyword in KEYWORDS}

INFO_LIMIT = 8
FIRST_ID = 1_000
ID_COUNT = 9_000

# key: 32 bytes; documents: a list of (id, keywords); searches: every keyword once, in search order
Choice = namedtuple("Choice", "key documents searches")
# queries: a list of (token, document ids); truth: token -> keyword
Log = namedtuple("Log", "queries truth")
Evaluation = namedtuple("Evaluation", "all_right all_named won right total wrong unnamed")
Result = namedtuple("Result", "won title detail")


def choose_game():
    """New key, new document ids, a new order of the documents and a new order of the searches."""
    random = secrets.SystemRandom()
    ids = [f"doc-{number}" for number in random.sample(range(FIRST_ID, FIRST_ID + ID_COUNT), len(COLLECTION))]
    contents = random.sample(COLLECTION, len(COLLECTION))
    return Choice(secrets.token_bytes(32), list(zip(ids, contents)), random.sample(KEYWORDS, len(KEYWORDS)))


def prf(key, label, data):
    """HMAC-SHA-256 over a label, the length of the data in 4 bytes, and the data."""
    message = f"crypto-lab/search-vault/v1/{label}".encode("ascii") + len(data).to_bytes(4, "big") + data
    return hmac.new(key, message, hashlib.sha256).digest()


def search_token(key, keyword):
    return prf(key, "token", keyword.encode("ascii"))


def address(token, counter):
    return prf(token, "address", counter.to_bytes(4, "big"))


def build_index(choice):
    """One entry for each keyword in each document, stored under an address that looks random."""
    index = {}
    for keyword in KEYWORDS:
        token = search_token(choice.key, keyword)
        ids = [name for name, keywords in choice.documents if keyword in keywords]
        for counter, name in enumerate(ids):
            index[address(token, counter)] = name
    return index


def search(index, token):
    """What the server does with a token: it reads address 0, 1, 2 and so on until one is missing."""
    found = []
    while (place := address(token, len(found))) in index:
        found.append(index[place])
    return found


def run_searches(choice):
    index = build_index(choice)
    queries, truth = [], {}
    for keyword in choice.searches:
        token = search_token(choice.key, keyword)
        queries.append((token.hex(), search(index, token)))
        truth[token.hex()] = keyword
    return Log(queries, truth)


def evaluate(names, log):
    """Check one answer against the real searches and state each win condition separately."""
    wrong = [query for query in log.queries if query[0] in names and names[query[0]] != log.truth[query[0]]]
    unnamed = [query for query in log.queries if query[0] not in names]
    all_right, all_named = not wrong, not unnamed
    total = len(log.queries)
    right = total - len(wrong) - len(unnamed)
    return Evaluation(all_right, all_named, all_right and all_named, right, total, wrong, unnamed)


def short(token):
    return f"{token[:8]}…"


def explain(result, names, log):
    """Say what happened in plain words. The game is over, so a searched keyword may be shown."""
    right, total = result.right, result.total
    score = f"{right} of {total} queries have the right name ({round(100 * right / total)}%)"
    if result.won:
        return Result(True, f"All {total} queries named", f"{score}. Your program used only the tokens, the document ids and the public numbers. It decrypted nothing.")
    if len(result.unnamed) == total:
        return Result(False, "No names returned", f"Your dictionary is empty. Return one keyword for each of the {total} tokens in the log.")
    if not result.all_right:
        token, documents = result.wrong[0]
        said, searched = names[token], log.truth[token]
        returned, volume = len(documents), KNOWN_VOLUMES[said]
        if volume == returned:
            reason = f"Both keywords are in {volume} documents, so the number of documents alone cannot tell them apart."
        else:
            reason = f'That query returned {returned} documents, but "{said}" is in {volume} documents.'
        return Result(False, "Some names are wrong", f'{score}. For example, query {short(token)} was a search for "{searched}", not for "{said}". {reason}')
    token = result.unnamed[0][0]
    return Result(False, "Some queries have no name", f'{score}, and no name is wrong. For example, query {short(token)} has no name. It was a search for "{log.truth[token]}".')


def quote(text):
    return json.dumps(text[:40], ensure_ascii=False)


def read_names(answer, log):
    """Read the answer strictly. A mistake in its form is an error, never a loss or a win."""
    if not isinstance(answer, dict):
        raise TypeError('recover(oracle) must return a dictionary (dict) that gives a keyword for each token, for example {token: "audit"}.')
    for token, name in answer.items():
        if token not in log.truth:
            raise ValueError(f"{quote(str(token))} is not a token in this game's log. Use the text in query[\"token\"] without any change.")
        if not isinstance(name, str):
            raise TypeError(f'The name for query {short(token)} must be text (str), for example "audit".')
        if name not in KNOWN_VOLUMES:
            raise ValueError(f'{quote(name)} is not one of the {len(KEYWORDS)} keywords. Use a key of info["known_volumes"] without any change.')
    return answer


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, choice=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._log = run_searches(choice or choose_game())
        self._calls = 0
        self._ended = False

    def _check_open(self):
        if self._ended:
            raise RuntimeError("this game has ended")

    def info(self, *arguments):
        """The server's log of 14 searches, and the public numbers about the 14 keywords."""
        self._check_open()
        self._calls += 1
        if self._calls > INFO_LIMIT:
            self._ended = True
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()")
        # The page receives no argument, None and an empty list in the same way.
        if arguments not in ((), (None,), ([],), ((),)):
            self._ended = True
            raise TypeError("call oracle.info() with nothing between the parentheses")
        return {
            "queries": [{"token": token, "documents": list(documents)} for token, documents in self._log.queries],
            "known_volumes": dict(KNOWN_VOLUMES),
            "known_overlaps": {keyword: dict(row) for keyword, row in KNOWN_OVERLAPS.items()},
        }

    def finish(self, answer):
        self._check_open()
        self._ended = True
        names = read_names(answer, self._log)
        return explain(evaluate(names, self._log), names, self._log)


def create_game(exercise):
    return Game(exercise)
