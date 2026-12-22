"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import hashlib
import hmac
import json
import subprocess
import sys
import tempfile
import unittest
from itertools import permutations, product
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "keyword-recovery.json").read_text(encoding="utf-8"))
EXERCISE = "keyword-recovery"
SOLUTION = ROOT / "solutions" / "keyword_recovery.py"
STARTER = ROOT / "starters" / "keyword_recovery.py"
RIGHT = FIXTURE["right_answer"]
TOKEN = {keyword: token for token, keyword in RIGHT.items()}
WON = "All 14 queries named"


def fixture_choice():
    documents = [(document["id"], tuple(document["keywords"])) for document in FIXTURE["collection"]]
    return oracle.Choice(bytes.fromhex(FIXTURE["key_hex"]), documents, FIXTURE["searches"])


def fixture_game():
    return oracle.Game(EXERCISE, fixture_choice())


def without(keyword, names=RIGHT):
    return {token: name for token, name in names.items() if token != TOKEN[keyword]}


class FixtureTests(unittest.TestCase):
    def test_the_values_computed_with_openssl_and_sqlite_are_reproduced(self):
        case = FIXTURE["rfc4231_case_2"]
        value = hmac.new(bytes.fromhex(case["key_hex"]), case["data"].encode("ascii"), hashlib.sha256).hexdigest()
        self.assertEqual(value, case["hmac_sha256_hex"])
        facts = fixture_game().info()
        self.assertEqual(facts, {name: FIXTURE[name] for name in ("queries", "known_volumes", "known_overlaps")})
        self.assertEqual(list(facts["known_volumes"]), list(oracle.KEYWORDS))
        self.assertEqual((len(oracle.COLLECTION), len(oracle.KEYWORDS), len(facts["queries"])), (24, 14, 14))
        result = fixture_game().finish(RIGHT)
        self.assertEqual((result.won, result.title), (True, WON))

    def test_volumes_leave_17280_assignments_and_overlaps_leave_one(self):
        groups = {}
        for keyword, volume in oracle.KNOWN_VOLUMES.items():
            groups.setdefault(volume, []).append(keyword)
        count = right = 0
        fitting = []
        for orders in product(*(permutations(group) for group in groups.values())):
            names = {old: new for group, order in zip(groups.values(), orders) for old, new in zip(group, order)}
            count += 1
            right += sum(old == new for old, new in names.items())
            known = oracle.KNOWN_OVERLAPS
            if all(known[a][b] == known[names[a]][names[b]] for a in names for b in names):
                fitting.append(names)
        self.assertEqual(count, FIXTURE["assignments_that_fit_the_volumes"])
        self.assertEqual((count, right / count), (17_280, FIXTURE["average_right_names_from_volumes_only"]))
        self.assertEqual(len(fitting), FIXTURE["assignments_that_also_fit_the_overlaps"])
        self.assertEqual(fitting, [{keyword: keyword for keyword in oracle.KEYWORDS}])


class GameTests(unittest.TestCase):
    def test_each_win_condition_matters_on_its_own(self):
        log = oracle.run_searches(fixture_choice())

        def state(names):
            result = oracle.evaluate(names, log)
            return result.all_right, result.all_named, result.won, result.right

        self.assertEqual(state(RIGHT), (True, True, True, 14))
        self.assertEqual(state({}), (True, False, False, 0))
        for token, keyword in RIGHT.items():
            self.assertEqual(state(without(keyword)), (True, False, False, 13))
            other = "bonus" if keyword == "audit" else "audit"
            self.assertEqual(state({**RIGHT, token: other}), (False, True, False, 13))

    def test_the_result_says_what_went_wrong(self):
        def say(names):
            result = fixture_game().finish(names)
            self.assertEqual(result.won, result.title == WON)
            return result.title, result.detail

        self.assertEqual(say({})[0], "No names returned")
        title, detail = say({**RIGHT, TOKEN["layoff"]: "merger"})
        self.assertEqual(title, "Some names are wrong")
        self.assertEqual(detail, f'13 of 14 queries have the right name (93%). For example, query {TOKEN["layoff"][:8]}… was a search for "layoff", not for "merger". Both keywords are in 4 documents, so the number of documents alone cannot tell them apart.')
        self.assertIn('That query returned 6 documents, but "harassment" is in 2 documents.', say({**RIGHT, TOKEN["audit"]: "harassment"})[1])
        title, detail = say(without("patent"))
        self.assertEqual(title, "Some queries have no name")
        self.assertIn(f'query {TOKEN["patent"][:8]}… has no name. It was a search for "patent".', detail)
        # A wrong name is explained before a missing one.
        self.assertEqual(say(without("patent", {**RIGHT, TOKEN["layoff"]: "merger"}))[0], "Some names are wrong")

    def test_every_game_has_new_tokens_ids_and_orders(self):
        self.assertEqual((oracle.FIRST_ID, oracle.ID_COUNT, oracle.INFO_LIMIT), (1000, 9000, 8))
        choices = [oracle.choose_game() for _ in range(200)]
        # 4,800 draws from 9,000 ids reach about 3,700 different ids, so the ids are new in every game.
        self.assertGreater(len({name for choice in choices for name, _ in choice.documents}), 3_000)
        for choice in choices:
            self.assertEqual(len({name for name, _ in choice.documents}), 24)
            self.assertEqual(sorted(keywords for _, keywords in choice.documents), sorted(oracle.COLLECTION))
            self.assertEqual(sorted(choice.searches), sorted(oracle.KEYWORDS))
            for name, _ in choice.documents:
                self.assertRegex(name, r"\Adoc-[1-9][0-9]{3}\Z")
        self.assertEqual(len({choice.key for choice in choices}), 200)
        self.assertEqual(len({tuple(choice.searches) for choice in choices}), 200)
        self.assertEqual(len({tuple(keywords for _, keywords in choice.documents) for choice in choices}), 200)
        first, second = (oracle.run_searches(choice).truth for choice in choices[:2])
        self.assertFalse(set(first) & set(second))

    def test_wrong_types_and_wrong_forms_stop_the_game(self):
        token = TOKEN["audit"]
        for wrong in (None, 7, True, "audit", b"audit", [token, "audit"], (token, "audit")):
            with self.assertRaisesRegex(TypeError, "must return a dictionary"):
                fixture_game().finish(wrong)
        for key in ("", "audit", token[:8], token.upper(), f" {token}", "__proto__"):
            with self.assertRaisesRegex(ValueError, "is not a token in this game's log"):
                fixture_game().finish({**RIGHT, key: "audit"})
        for value in (None, 7, ["audit"], b"audit"):
            with self.assertRaisesRegex(TypeError, f"The name for query {token[:8]}… must be text"):
                fixture_game().finish({token: value})
        for value in ("", "Audit", "audit ", "payroll"):
            with self.assertRaisesRegex(ValueError, "is not one of the 14 keywords"):
                fixture_game().finish({token: value})

    def test_extra_calls_and_calls_after_the_end_stop_the_game(self):
        game = fixture_game()
        for _ in range(8):
            game.info()["queries"].clear()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "has ended"):
            game.finish(RIGHT)
        # As on the page, None and an empty list count as nothing. Everything else is refused.
        for nothing in ((), (None,), ([],)):
            self.assertEqual(fixture_game().info(*nothing), fixture_game().info())
        for something in (("audit",), (0,), (False,), (b"",), (None, None)):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                fixture_game().info(*something)
        finished = fixture_game()
        finished.finish({})
        for call in (finished.info, lambda: finished.finish(RIGHT)):
            with self.assertRaisesRegex(RuntimeError, "has ended"):
                call()


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_fresh_games_and_loses_without_the_overlaps(self):
        start = run_game.load_program(SOLUTION)
        for _ in range(20):
            result = run_game.play(start(), EXERCISE)
            self.assertEqual((result.won, result.title), (True, WON))

        text = SOLUTION.read_text(encoding="utf-8")
        check = "if len(results[token] & results[other]) != overlaps[keyword][name]:"
        self.assertEqual(text.count(check), 1)
        with tempfile.TemporaryDirectory() as folder:
            control = Path(folder) / "keyword_recovery.py"
            control.write_text(text.replace(check, "if False:"), encoding="utf-8")
            start = run_game.load_program(control)
            for _ in range(20):
                # Only the two keywords with a volume of their own are left without a doubt.
                result = run_game.play(start(), EXERCISE)
                self.assertEqual((result.won, result.title), (False, "Some queries have no name"))
                self.assertIn("2 of 14 queries have the right name", result.detail)

    def test_guessing_among_equal_volumes_names_about_5_of_14_queries(self):
        def guess(game):
            info = game.info()
            left = list(info["known_volumes"])
            names = {}
            for query in info["queries"]:
                fitting = [name for name in left if info["known_volumes"][name] == len(query["documents"])]
                names[query["token"]] = fitting[0]
                left.remove(fitting[0])
            return names

        results = [run_game.play(guess, EXERCISE) for _ in range(400)]
        # The searches come in a random order, so all 17,280 assignments are equally likely.
        # Three or more wins in 400 games would happen less than once in 400,000 runs.
        self.assertLess(sum(result.won for result in results), 3)
        # The average is 5 and the variance of one game is 3, so 4.4 and 5.6 are 6.9 standard errors away.
        average = sum(int(result.detail.split(" of 14 ")[0]) for result in results) / 400
        self.assertTrue(4.4 < average < 5.6, average)

    def test_a_program_receives_only_info_and_cannot_hide_a_broken_rule(self):
        def look(game):
            self.assertEqual([name for name in dir(game) if not name.startswith("_")], ["info"])
            return {}

        def hide_the_error(game):
            for _ in range(9):
                try:
                    game.info()
                except RuntimeError:
                    pass
            return {}

        self.assertEqual(run_game.play(look, EXERCISE).title, "No names returned")
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            run_game.play(hide_the_error, EXERCISE)

    def test_the_command_line_counts_the_wins(self):
        for program, line in ((SOLUTION, f"{EXERCISE}: 2/2 wins"), (STARTER, f"{EXERCISE}: 0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(program), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
