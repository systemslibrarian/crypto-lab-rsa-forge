# RSA Forge Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-rsa-forge/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/no_padding.py` and read it. It reads one copy of the message and prints it.
2. Run it. It returns the ciphertext instead of the message, so it wins no games yet.

   ```sh
   python3 run_game.py starters/no_padding.py
   ```

3. Change the program until it wins.
4. Then run the same program against copies with OAEP padding:

   ```sh
   python3 run_game.py starters/no_padding.py --exercise oaep
   ```

On Windows, type `py` instead of `python3`.

## The two exercises

| Exercise | How each copy is encrypted | What your program returns |
| --- | --- | --- |
| `no-padding` | the message is one large whole number m, and c = m³ mod n | the secret message, as bytes |
| `oaep` | OAEP mixes 32 new random bytes into the message first, and then the copy is encrypted in the same way | the same, but the program from the first exercise should win no game here |

The same message is sent to three recipients. Each recipient has a different modulus n, and all three
use the public exponent e = 3. You do not have a private key.
In Python, the number m of the first exercise is `int.from_bytes(message, "big")`.

`oracle.intercept()` returns the copy for the next recipient, as a dictionary:

- `recipient`: 1, 2 or 3
- `n`: the modulus, as decimal text
- `e`: the public exponent, always 3
- `c`: the ciphertext, as decimal text

You may call it three times per game. `int(copy["n"])` turns the text into a whole number.

Every game makes a new message of 30 characters (capital letters and digits) and three new keys. The
moduli have 255 or 256 bits in the first exercise, and 767 or 768 bits in the second one, because OAEP
needs more room. You win when you return exactly the secret message, as bytes. You have one answer per
game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the three recipients and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read them.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The keys here are far too small for real use. Real software should use a maintained and reviewed
library, with keys of at least 2048 bits and OAEP padding.
