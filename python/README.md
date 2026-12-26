# McEliece Gate Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-mceliece-gate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

## Start here

1. Open `starters/information_set.py` and read it. It already reads the public key and the
   ciphertext for you and asks for one shuffle.
2. Run it. It says that no bit was flipped, so it wins no games yet.

   ```sh
   python3 run_game.py starters/information_set.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The game

Bob has a small binary Goppa code with 16 positions. He publishes a scrambled generator matrix:
the public key, 8 rows of 16 bits. Alice adds some of these rows, which gives a codeword, and then
she flips exactly 2 of its 16 bits. The result is the ciphertext. You are the eavesdropper. Find
the two flipped bits.

| Call | What your program receives | How often per game |
| --- | --- | --- |
| `oracle.info()` | a dictionary with `"public_key"` (8 lists of 16 bits), `"ciphertext"` (a list of 16 bits) and `"error_weight"` (the number 2) | free, up to 8 times |
| `oracle.shuffle()` | the positions 0 to 15 in a new random order; one call is one try | up to 64 times |

Adding two bits is XOR: 1 + 1 = 0. Both calls take nothing between the parentheses.

**The information set** of a shuffle: read the order from left to right and take a position when its
column in the public key is independent of the columns that you took before. That means: it is
not the sum of some of them. Stop when you have eight. Eight such positions fix a codeword completely.

**The vector** of a shuffle is a list of 16 numbers, each 0 or 1. It has only zeros on the information
set, and flipping its ones in the ciphertext gives a codeword. Each shuffle has exactly one such vector.

Return a list with one vector for each shuffle, in the order of the shuffles. The last one must be
the error vector, which has a 1 at each flipped position. You win when all four of these are true:

1. You return one vector for each shuffle, and you make at least one shuffle.
2. For each vector, flipping its ones in the ciphertext gives a codeword.
3. Each vector has only zeros on the information set of its shuffle.
4. The last vector has exactly 2 ones.

You return every vector because this code is tiny. A search through all 120 pairs of positions is quick
too, and it finds the error vector, but not the vectors of the tries that failed. The number of
vectors is the number of tries, and this tells you the cost of the method.

`run_game.py` prints the number of tries of every game that you win, then your success rate with a 95%
interval. Add `--trials 20` to play more games.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: Bob's code, Alice's encryption and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This code is far too small to protect anything. The smallest Classic McEliece parameter set has
3,488 positions and 64 errors, and this simple method would need about 2^143 tries there.
