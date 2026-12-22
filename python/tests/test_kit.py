"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import itertools
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "information-set.json").read_text(encoding="utf-8"))
CASES = FIXTURE["encryptions"]
SOLUTION = ROOT / "solutions" / "information_set.py"
STARTER = ROOT / "starters" / "information_set.py"


def fixture_sent(case):
    return oracle.Encryption(case["public_key"], case["column_order"], case["error"], case["ciphertext"])


def first_case_game(shuffles=()):
    return oracle.Game(fixture_sent(CASES[0]), shuffles)


def full_search(info):
    """Try all 256 messages. This finds the error vector without any shuffle."""
    for message in itertools.product((0, 1), repeat=8):
        error = oracle.add(oracle.combine(message, info["public_key"]), info["ciphertext"])
        if sum(error) == info["error_weight"]:
            return error


def search_only(game_oracle):
    """A full search that asks for no shuffle."""
    return [full_search(game_oracle.info())]


def search_and_wait(game_oracle):
    """A full search that then shuffles until the information set misses both errors."""
    info = game_oracle.info()
    error, vectors = full_search(info), []
    while len(vectors) < oracle.TRY_LIMIT:
        trusted = oracle.reduce_rows(info["public_key"], game_oracle.shuffle())[1]
        vectors.append(error)
        if not any(error[position] for position in trusted):
            break
    return vectors


def first_try_only(game_oracle):
    """The solution without its key idea: accept the first try and never check the weight."""
    info = game_oracle.info()
    solution = run_game.load_program(SOLUTION)()
    codeword = solution.__globals__["codeword_from"](info["public_key"], info["ciphertext"], game_oracle.shuffle())
    return [oracle.add(info["ciphertext"], codeword)]


class CodeTests(unittest.TestCase):
    def test_the_independent_code_matrices_and_weights_are_reproduced(self):
        self.assertEqual(FIXTURE["goppa_polynomial"], [oracle.GOPPA_CONSTANT, 1, 1])
        self.assertEqual(oracle.CHECKS, FIXTURE["parity_check"])
        for rows in (oracle.GENERATOR, FIXTURE["generator"]):
            words = {tuple(oracle.combine(m, rows)) for m in itertools.product((0, 1), repeat=8)}
            weights = {str(w): sum(sum(word) == w for word in words) for w in sorted({sum(word) for word in words})}
            self.assertEqual(weights, FIXTURE["weight_distribution"])
        self.assertEqual(oracle.reduce_rows(oracle.GENERATOR, range(16)), oracle.reduce_rows(FIXTURE["generator"], range(16)))

    def test_the_fixture_encryptions_and_information_sets_are_reproduced(self):
        for case in CASES:
            sent = fixture_sent(case)
            self.assertEqual(oracle.add(oracle.combine(case["message"], case["public_key"]), case["error"]), case["ciphertext"])
            self.assertTrue(all(oracle.is_codeword(sent, row) for row in case["public_key"]))
            self.assertFalse(oracle.is_codeword(sent, case["ciphertext"]))
            solve = run_game.load_program(SOLUTION)().__globals__["codeword_from"]
            for item in case["shuffles"]:
                self.assertEqual(sorted(oracle.reduce_rows(case["public_key"], item["order"])[1]), item["information_set"])
                candidate = oracle.add(case["ciphertext"], solve(case["public_key"], case["ciphertext"], item["order"]))
                self.assertEqual(candidate, item["vector"])
                self.assertEqual(sum(candidate) == 2, item["error_free"])


class GameTests(unittest.TestCase):
    def test_each_win_condition_matters_on_its_own(self):
        for case in CASES:
            for item in case["judged"]:
                result = oracle.judge(item["answer"], fixture_sent(case), item["shuffles"])
                self.assertEqual(result.title, item["title"], item["name"])
                self.assertEqual(result.won, item["title"] == "Error vector recovered", item["name"])

    def test_one_information_set_avoids_the_errors_of_28_patterns_in_120(self):
        # Every set of eight positions leaves C(8, 2) = 28 of the C(16, 2) = 120 pairs outside.
        case = CASES[0]
        for item in case["shuffles"][:3]:
            wins = 0
            for pair in itertools.combinations(range(16), 2):
                error = [int(position in pair) for position in range(16)]
                sent = oracle.Encryption(case["public_key"], case["column_order"], error, oracle.add(error, case["public_key"][0]))
                wins += oracle.judge([error], sent, [item["order"]]).won
            self.assertEqual(wins, 28)

    def test_info_and_shuffle_give_the_public_values_and_every_game_is_new(self):
        game = first_case_game()
        facts = game.info()
        self.assertEqual(facts, {"public_key": CASES[0]["public_key"], "ciphertext": CASES[0]["ciphertext"], "error_weight": 2})
        facts["ciphertext"][0] ^= 1
        self.assertEqual(game.info()["ciphertext"], CASES[0]["ciphertext"])
        games = [oracle.create_game("information-set") for _ in range(12)]
        self.assertEqual(len({str(one.info()["public_key"]) for one in games}), 12)
        self.assertGreater(len({str(one._sent.error) for one in games}), 1)
        orders = [tuple(games[0].shuffle()) for _ in range(12)]
        self.assertEqual(len(set(orders)), 12)
        self.assertTrue(all(sorted(order) == list(range(16)) for order in orders))
        for one in games:
            self.assertEqual(sum(one._sent.error), 2)
            self.assertTrue(oracle.is_codeword(one._sent, oracle.add(one._sent.ciphertext, one._sent.error)))

    def test_wrong_answers_arguments_and_extra_calls_stop_the_game(self):
        right = CASES[0]["error"]
        clean = next(item["order"] for item in CASES[0]["shuffles"] if item["error_free"])
        for wrong, words in (
            (None, "not a list"), ("0" * 16, "not a list"), (7, "not a list"), (bytes(right), "not a list"), ({"error": right}, "not a list"),
            (right, r"Vector number 1 in your list is not a list. If you have only one vector, return \[vector\]"),
            ([right, None], "number 2 in your list is not a list"), ([right, "0" * 16], "number 2 in your list is not a list"),
            ([bytes(right)], "is a bytes value"), ([[0]], "has 1 item"), ([right[:15]], "has 15 items"), ([right + [0]], "has 17 items"),
            ([[2] + right[1:]], "at position 0"), ([[True] + right[1:]], "at position 0"), ([["1"] + right[1:]], "at position 0"),
            ([right[:1] + [0.5] + right[2:]], "at position 1"), ([right] * 65, "at most 64 shuffles"),
        ):
            with self.assertRaisesRegex((TypeError, ValueError), words, msg=repr(wrong)):
                first_case_game().finish(wrong)
        for accepted in ([right], (right,), [tuple(right)], [[float(bit) for bit in right]]):
            game = first_case_game([clean])
            game.shuffle()
            self.assertTrue(game.finish(accepted).won)
        for name in ("info", "shuffle"):
            for argument in (None, 0, "x", b"", [0], {}):
                with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                    getattr(first_case_game(), name)(argument)
        game = first_case_game()
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()
        for _ in range(oracle.TRY_LIMIT):
            game.shuffle()
        with self.assertRaisesRegex(RuntimeError, "allows 64 calls"):
            game.shuffle()


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_the_controls_do_what_the_counting_says(self):
        start = run_game.load_program(SOLUTION)
        self.assertTrue(all(run_game.play(start(), "information-set").won for _ in range(200)))
        titles = {run_game.play(search_only, "information-set").title for _ in range(20)}
        self.assertEqual(titles, {"No shuffle, so no try"})
        # 7/30 of 1500 games is 350, with a standard deviation of 16.4. Six deviations on each side.
        wins = sum(run_game.play(first_try_only, "information-set").won for _ in range(1500))
        self.assertTrue(251 <= wins <= 449, wins)

    def test_a_full_search_cannot_win_by_waiting_for_a_good_shuffle(self):
        # It wins only when the first shuffle is already good: 7/30 of 600 games is 140, deviation 10.4.
        results = [run_game.play(search_and_wait, "information-set") for _ in range(600)]
        self.assertEqual({one.title for one in results if not one.won}, {"A vector does not fit its shuffle"})
        self.assertTrue(all(one.detail.endswith("found with 1 try") for one in results if one.won))
        self.assertTrue(78 <= sum(one.won for one in results) <= 202)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for path, line in ((SOLUTION, "information-set: 2/2 wins"), (STARTER, "information-set: 0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(path), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
