"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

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

FIXTURE = json.loads((ROOT / "fixtures" / "hastad-broadcast.json").read_text(encoding="utf-8"))
MESSAGE = FIXTURE["message"].encode("ascii")
M, CUBE = int(FIXTURE["message_number"]), int(FIXTURE["cube"])
SOLUTION = (ROOT / "solutions" / "no_padding.py").read_text(encoding="utf-8")


def changed(old, new):
    """The solution with one line changed."""
    if SOLUTION.count(old) != 1:
        raise AssertionError(f"the solution no longer contains exactly once: {old}")
    return SOLUTION.replace(old, new)


# The control reads only two copies. Two moduli together are smaller than m ** 3, so this can never win.
CONTROL = changed("range(3)", "range(2)")
# These take a step out, or take the cube root with a float.
NO_ROOT = changed("m = cube_root(cube)", "m = cube")
FLOAT = changed("m = cube_root(cube)", "m = round(cube ** (1 / 3))")


def broadcast(exercise="no-padding"):
    copies = FIXTURE["oaep" if exercise == "oaep" else "no_padding"]
    return oracle.Broadcast(MESSAGE, tuple(oracle.Copy(int(copy["n"]), int(copy["c"])) for copy in copies))


def new_game(exercise="no-padding"):
    return oracle.Game(exercise, broadcast(exercise))


def as_bytes(number):
    return number.to_bytes((number.bit_length() + 7) // 8, "big")


def load(source):
    """Compile a program the way run_game.py does, from text instead of a file."""
    code = compile(source, "<program>", "exec")
    namespace = {"__name__": "__student__"}
    namespace.update({name: getattr(run_game.helpers, name) for name in run_game.helpers.__all__})
    exec(code, namespace)
    return namespace


def play(source, game):
    """Play one game with fixed values through the same door as run_game.py."""
    seen, errors = run_game.open_oracle(game)
    answer = load(source)["recover"](seen)
    if errors:
        raise errors[0]
    return game.finish(run_game.as_sent(answer))


class NumberTests(unittest.TestCase):
    def test_encryption_and_every_step_of_the_attack_agree_with_openssl_and_bc(self):
        self.assertEqual(int.from_bytes(MESSAGE, "big"), M)
        moduli = [copy.n for copy in broadcast().copies]
        ciphertexts = [copy.c for copy in broadcast().copies]
        self.assertEqual([oracle.encrypt(MESSAGE, n, "no-padding") for n in moduli], ciphertexts)
        solution = load(SOLUTION)
        self.assertEqual(solution["combine"](ciphertexts, moduli), CUBE)
        self.assertEqual(solution["cube_root"](CUBE), M)
        two = FIXTURE["two_copies"]
        self.assertEqual(solution["combine"](ciphertexts[:2], moduli[:2]), int(two["combined"]))
        self.assertEqual(solution["cube_root"](int(two["combined"])), int(two["cube_root"]))
        self.assertEqual([solution["cube_root"](number) for number in (0, 1, 7, 8, 9, 26, 27)], [0, 1, 1, 2, 2, 2, 3])

    def test_oaep_agrees_with_openssl_and_a_published_test(self):
        for copy in FIXTURE["oaep"]:
            n, seed = int(copy["n"]), bytes.fromhex(copy["seed"])
            self.assertEqual(oracle.oaep_encode(MESSAGE, 80, seed).hex(), copy["encoded"])
            self.assertEqual(oracle.encrypt(MESSAGE, n, "oaep", seed), int(copy["c"]))
        published = FIXTURE["published_oaep"]
        encoded = oracle.oaep_encode(published["message"].encode("ascii"), 256, bytes.fromhex(published["seed"]))
        self.assertEqual(encoded.hex(), published["encoded"])

    def test_the_prime_test_and_the_keys(self):
        primes = [n for n in range(2, 2000) if all(n % d for d in range(2, int(n**0.5) + 1))]
        self.assertEqual([n for n in range(2000) if oracle.is_prime(n)], primes)
        # Composite numbers that fool weaker tests, and a known large prime.
        for composite in (561, 41041, 3215031751, 3825123056546413051, 318665857834031151167461):
            self.assertFalse(oracle.is_prime(composite))
        self.assertTrue(oracle.is_prime(2**127 - 1))
        for bits in oracle.MODULUS_BITS.values():
            self.assertIn(oracle.fresh_modulus(bits).bit_length(), (bits - 1, bits))
        for copy in FIXTURE["no_padding"]:
            self.assertIn(int(copy["n"]).bit_length(), (127, 128))

    def test_three_copies_are_always_enough_and_two_never_are(self):
        low, high = (int.from_bytes(character * 14, "big") for character in (b"2", b"Z"))
        self.assertEqual((min(oracle.ALPHABET), max(oracle.ALPHABET), oracle.MESSAGE_LENGTH), ("2", "Z", 14))
        self.assertLess(high**3, (2**126) ** 3)
        self.assertGreater(low**3, (2**128) ** 2)


class GameTests(unittest.TestCase):
    def test_only_the_exact_message_wins_and_the_titles_say_why_not(self):
        for answer, title in (
            (MESSAGE, "Message recovered"),
            (b"", "No message"),
            (b"\x00" + MESSAGE, "Right number, but extra zero bytes"),
            (as_bytes(CUBE), "This is m³, not m"),
            (as_bytes(M + 1), "Very close, but not exact"),
            (as_bytes(M - (M >> 33)), "Very close, but not exact"),
            (as_bytes(M + (M >> 31)), "This is not the message"),
            (as_bytes(CUBE + 1), "This is not the message"),
            (MESSAGE + b"\n", "This is not the message"),
            (MESSAGE[:13], "This is not the message"),
            (MESSAGE.lower(), "This is not the message"),
            (str(M).encode("ascii"), "This is not the message"),
            (bytes(14), "This is not the message"),
        ):
            result = new_game().finish(answer)
            self.assertEqual((result.won, result.title), (answer == MESSAGE, title), answer)
            closed = new_game("oaep").finish(answer)
            shared = ("Message recovered", "No message", "Right number, but extra zero bytes")
            self.assertEqual((closed.won, closed.title), (answer == MESSAGE, title if title in shared else "This is not the message"), answer)
        self.assertIn("three different numbers", new_game("oaep").finish(b"A").detail)

    def test_a_longer_answer_than_the_page_takes_stops_the_game(self):
        longest = bytes(oracle.MAX_ANSWER - 14) + MESSAGE
        self.assertEqual((len(longest), new_game().finish(longest).title), (16_384, "Right number, but extra zero bytes"))
        with self.assertRaisesRegex(ValueError, "returned 16385 bytes, but an answer may have at most 16384"):
            new_game().finish(b"\x00" + longest)

    def test_every_game_is_new_and_a_copy_gives_no_secret(self):
        made = [oracle.fresh_broadcast("no-padding") for _ in range(100)]
        self.assertEqual(len({each.message for each in made}), 100)
        self.assertEqual(len({copy.n for each in made for copy in each.copies}), 300)
        self.assertEqual({len(each.message) for each in made}, {14})
        self.assertEqual(set(b"".join(each.message for each in made)), set(oracle.ALPHABET.encode("ascii")))
        n = int(FIXTURE["oaep"][0]["n"])
        self.assertEqual(len({oracle.encrypt(MESSAGE, n, "oaep") for _ in range(20)}), 20)
        self.assertEqual(len({oracle.encrypt(MESSAGE, n, "no-padding") for _ in range(20)}), 1)
        for exercise in oracle.EXERCISES:
            game = new_game(exercise)
            for number, copy in enumerate(broadcast(exercise).copies, 1):
                self.assertEqual(game.intercept(), {"recipient": number, "n": str(copy.n), "e": 3, "c": str(copy.c)})

    def test_wrong_types_arguments_and_a_fourth_call_stop_the_game(self):
        for wrong, says in (
            ("text", "returned text"), (7, "returned a number"), (1.5, "returned a number"), ([83, 69], "returned a list"),
            ((b"a", b"b"), "returned a list"), (None, "must return the message as bytes"), (True, "must return the message as bytes"),
            ({"message": b"a"}, "must return the message as bytes"),
        ):
            with self.assertRaisesRegex(TypeError, says):
                new_game().finish(wrong)
        for wrong in ((1,), (0,), ("copy",), (False,), ([1],), (None, None), (b"",), ({},)):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                new_game().intercept(*wrong)
        game = new_game()
        for empty in ((None,), ([],), ((),)):  # as on the page, these all mean no argument
            game.intercept(*empty)
        with self.assertRaisesRegex(RuntimeError, "allows 3 oracle calls, and your program made call number 4"):
            game.intercept("copy")  # the number of calls is looked at first, as on the page

    def test_the_program_sees_only_intercept_and_a_caught_error_still_ends_the_game(self):
        game = oracle.create_game("no-padding")
        self.assertEqual([name for name in dir(game) if not name.startswith("_")], ["finish", "intercept"])
        cheat = changed("    cube = combine", "    try:\n        oracle.intercept()\n    except RuntimeError:\n        pass\n    cube = combine")
        with self.assertRaisesRegex(RuntimeError, "call number 4"):
            play(cheat, new_game())


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_the_control_and_the_other_programs_do_not(self):
        for _ in range(20):
            self.assertTrue(run_game.play(load(SOLUTION)["recover"], "no-padding").won)
            for source, title in ((CONTROL, "This is not the message"), (NO_ROOT, "This is m³, not m"), (FLOAT, "Very close, but not exact")):
                result = run_game.play(load(source)["recover"], "no-padding")
                self.assertEqual((result.won, result.title), (False, title))
        for _ in range(3):
            closed = run_game.play(load(SOLUTION)["recover"], "oaep")
            self.assertEqual((closed.won, closed.title), (False, "This is not the message"))

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, extra, line in (
            ("solutions", [], "no-padding: 2/2 wins"),
            ("starters", [], "no-padding: 0/2 wins"),
            ("solutions", ["--exercise", "oaep"], "oaep: 0/2 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "no_padding.py"), "--trials", "2", *extra]
            done = subprocess.run(command, capture_output=True, text=True, check=True, cwd=ROOT)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
