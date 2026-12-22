"""The three recipients and the rules of the game, in plain Python.

This is an independent version of the game on the page. It uses the same key sizes, the same
OAEP encoding, the same limit and the same results. The keys are far too small for real use.
"""

import hashlib
import secrets
from typing import NamedTuple

from labkit.helpers import xor

EXERCISES = ("no-padding", "oaep")
E = 3
RECIPIENTS = 3
MODULUS_BITS = {"no-padding": 128, "oaep": 640}
MESSAGE_LENGTH = 14
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
SHA256_BYTES = 32
MAX_ANSWER = 16_384  # the page takes at most this many bytes in one value


class Result(NamedTuple):
    won: bool
    title: str
    detail: str


class Copy(NamedTuple):
    """One recipient's modulus, and the message encrypted for this recipient."""

    n: int
    c: int


class Broadcast(NamedTuple):
    """Everything that a new game draws. Your program sees only the copies."""

    message: bytes
    copies: tuple


def is_prime(n):
    """The Miller-Rabin test. It calls a composite number prime with a chance below 4^-32."""
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    if n in small:
        return True
    if n < 2 or any(n % p == 0 for p in small):
        return False
    odd, twos = n - 1, 0
    while odd % 2 == 0:
        odd, twos = odd // 2, twos + 1
    for _ in range(32):
        x = pow(secrets.randbelow(n - 3) + 2, odd, n)
        if x in (1, n - 1):
            continue
        for _ in range(twos - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def fresh_modulus(bits):
    """n = p * q for two new primes. With e = 3, neither p - 1 nor q - 1 may be a multiple of 3."""
    primes = []
    while len(primes) < 2:
        candidate = secrets.randbits(bits // 2) | 1 << (bits // 2 - 1) | 1
        if candidate % E != 1 and candidate not in primes and is_prime(candidate):
            primes.append(candidate)
    return primes[0] * primes[1]


def mgf1(seed, length):
    """RFC 8017, appendix B.2.1: stretch a seed to any length with SHA-256."""
    blocks = (hashlib.sha256(seed + counter.to_bytes(4, "big")).digest() for counter in range(length // SHA256_BYTES + 1))
    return b"".join(blocks)[:length]


def oaep_encode(message, length, seed):
    """RFC 8017, section 7.1.1, step 2, with an empty label."""
    zeros = bytes(length - len(message) - 2 * SHA256_BYTES - 2)
    data = hashlib.sha256(b"").digest() + zeros + b"\x01" + message
    masked_data = xor(data, mgf1(seed, len(data)))
    return b"\x00" + xor(seed, mgf1(masked_data, SHA256_BYTES)) + masked_data


def encrypt(message, n, exercise, seed=None):
    """Encrypt one copy. With OAEP, new random bytes are mixed into the message first."""
    if exercise == "oaep":
        message = oaep_encode(message, (n.bit_length() + 7) // 8, seed or secrets.token_bytes(SHA256_BYTES))
    return pow(int.from_bytes(message, "big"), E, n)


def fresh_broadcast(exercise):
    message = "".join(secrets.choice(ALPHABET) for _ in range(MESSAGE_LENGTH)).encode("ascii")
    moduli = [fresh_modulus(MODULUS_BITS[exercise]) for _ in range(RECIPIENTS)]
    return Broadcast(message, tuple(Copy(n, encrypt(message, n, exercise)) for n in moduli))


def explain(answer, message, exercise, copies_read):
    """Name the first thing that went wrong."""
    if answer == message:
        return Result(True, "Message recovered", f"the message is {message.decode('ascii')}; your program read {copies_read} of the {RECIPIENTS} copies and had no private key")
    if not answer:
        return Result(False, "No message", f"you returned no bytes; the message has {MESSAGE_LENGTH} characters")
    m, number = int.from_bytes(message, "big"), int.from_bytes(answer, "big")
    if number == m:
        return Result(False, "Right number, but extra zero bytes", f"return only the {MESSAGE_LENGTH} bytes of the message, without zero bytes in front")
    if exercise == "oaep":
        return Result(False, "This is not the message", "OAEP mixed new random bytes into every copy, so the ciphertexts come from the cubes of three different numbers")
    if number == m**3:
        return Result(False, "This is m³, not m", "the copies are combined correctly; the step that is missing is the cube root")
    if abs(number - m) << 32 < m:
        return Result(False, "Very close, but not exact", "only the last digits are wrong; a float keeps only about 16 digits, so use whole numbers (int) in every step, and check where your search for the cube root stops")
    return Result(False, "This is not the message", f"your program read {copies_read} of the {RECIPIENTS} copies; m ** 3 % n must be equal to c for every copy")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, broadcast=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._broadcast = broadcast or fresh_broadcast(exercise)
        self._calls = 0

    def intercept(self, *arguments):
        """The copy for the next recipient: a dictionary with "recipient", "n", "e" and "c"."""
        # The same checks in the same order as the page. The page cannot tell intercept() from
        # intercept([]) or intercept(None), so neither does this.
        self._calls += 1
        if self._calls > RECIPIENTS:
            raise RuntimeError(f"Over budget: this game allows {RECIPIENTS} oracle calls, and your program made call number {self._calls} (oracle.intercept).")
        empty = all(value is None or (isinstance(value, (list, tuple)) and not len(value)) for value in arguments)
        if len(arguments) > 1 or not empty:
            raise TypeError("Call oracle.intercept() with nothing between the parentheses. Each call gives you the next copy.")
        copy = self._broadcast.copies[self._calls - 1]
        return {"recipient": self._calls, "n": str(copy.n), "e": E, "c": str(copy.c)}

    def finish(self, answer):
        if isinstance(answer, bytes):
            if len(answer) > MAX_ANSWER:
                raise ValueError(f"recover(oracle) returned {len(answer)} bytes, but an answer may have at most {MAX_ANSWER}. The message has {MESSAGE_LENGTH} bytes.")
            return explain(answer, self._broadcast.message, self._exercise, self._calls)
        if isinstance(answer, str):
            raise TypeError('recover(oracle) returned text, but it must return bytes. Turn text into bytes with text.encode("ascii").')
        if isinstance(answer, (int, float)) and not isinstance(answer, bool):
            raise TypeError('recover(oracle) returned a number, but it must return bytes. Turn a whole number m into bytes with m.to_bytes((m.bit_length() + 7) // 8, "big").')
        if isinstance(answer, (list, tuple)):
            raise TypeError("recover(oracle) returned a list, but it must return bytes. Turn a list of byte values into bytes with bytes(values).")
        raise TypeError("recover(oracle) must return the message as bytes.")


def create_game(exercise):
    return Game(exercise)
