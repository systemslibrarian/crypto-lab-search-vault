# Search Vault Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-search-vault/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

Run only your own or trusted Python files. The native kit runs them with your local account’s
permissions, including access to files and the network available to that account.

1. Open `starters/keyword_recovery.py` and read it. It already prints a part of what your program
   receives.
2. Run it. It gives the keywords to the tokens in the order of the list, without any reason, so it
   wins no games yet.

   ```sh
   python3 run_game.py starters/keyword_recovery.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

You are the server. You store 24 encrypted documents and an encrypted search index. The client
searches for each of 14 keywords once, in a random order. For every search you see a token, which looks
like random text, and the ids of the documents that you return. `oracle.info()` gives you this log and
the public numbers about the keywords:

| Value | What it is |
| --- | --- |
| `info["queries"]` | a list with one entry for each search: `query["token"]` is a text, `query["documents"]` is a list of document ids |
| `info["known_volumes"]` | for each keyword, the number of documents that contain it: `info["known_volumes"]["audit"]` is 6 |
| `info["known_overlaps"]` | for each pair of keywords, the number of documents that contain both: `info["known_overlaps"]["audit"]["breach"]` is 2 |

The number of documents that contain a keyword is its **volume**. The number of documents that contain two
keywords is their **overlap**.

Your program must return a dictionary (`dict`) with one keyword for each token, for example
`{token: "audit"}`.

You win when two things are true: every query has a name, and every name is the keyword that the client
searched for. You may call `oracle.info()` up to 8 times in a game, and you give one answer.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

**A good first test:** only one keyword has the volume 6. Find its token, and count how many documents
that query shares with each of the other queries.

**What volumes alone can do:** four keywords have the volume 3, five have the volume 4, and three have the
volume 5. A program that compares only volumes has to guess inside these groups. There are
4! · 5! · 3! = 17,280 ways to do that, and only one of them is right.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the index, the searches and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the keywords of the 24 documents and small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The documents are invented, and nothing here contacts a real server. The public numbers in this game are
exact. For real data, an attacker often has only estimates, and then the attack can find fewer names.
