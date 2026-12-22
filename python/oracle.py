"""The McEliece Gate game: find the two flipped bits of a toy McEliece ciphertext.

Bob has a small binary Goppa code with 16 positions. He scrambles its generator matrix and
publishes the result. Alice encrypts a random message: she adds rows of the public key and then
flips exactly 2 of the 16 bits. You see the public key and the ciphertext. Your job is to find
the error vector, which has a 1 at each flipped position.

You return one vector for each shuffle. The code is so small that a full search finds the error
vector at once. A program could then shuffle until an information set misses both errors. But
it has no vectors for the shuffles before that, so it cannot win in this way.

This file is a separate Python version of the game on the page. It uses only the Python
standard library.
"""

import secrets
from collections import namedtuple

EXERCISES = ("information-set",)
POSITIONS = 16  # n: bits in a codeword
ROWS = 8  # k: bits in a message, and rows in the public key
ERROR_WEIGHT = 2  # t: bits that Alice flips
INFO_LIMIT = 8
TRY_LIMIT = 64
GOPPA_CONSTANT = 8  # Bob's Goppa polynomial is g(z) = z^2 + z + 8 over GF(16)

Encryption = namedtuple("Encryption", "public_key order error ciphertext")
Result = namedtuple("Result", "won title detail")


# ---- Bob's code -------------------------------------------------------------


def multiply(a, b):
    """Multiply in GF(16) with the polynomial x^4 + x + 1."""
    product = 0
    for bit in range(4):
        if b >> bit & 1:
            product ^= a << bit
    for bit in (6, 5, 4):
        if product >> bit & 1:
            product ^= 0b10011 << (bit - 4)
    return product


def parity_check():
    """The 8 parity checks of the Goppa code: the bits of 1/g(a) and of a/g(a) for every a."""
    inverse = {a: b for a in range(1, 16) for b in range(1, 16) if multiply(a, b) == 1}
    first = [inverse[multiply(a, a) ^ a ^ GOPPA_CONSTANT] for a in range(POSITIONS)]
    second = [multiply(a, value) for a, value in enumerate(first)]
    return [[value >> bit & 1 for value in line] for line in (first, second) for bit in range(4)]


def add(a, b):
    return [x ^ y for x, y in zip(a, b)]


def reduce_rows(rows, order):
    """Gaussian elimination, column by column in this order.

    Returns the reduced rows and the columns that were used. Those columns are independent:
    a column that depends on the columns before it is skipped.
    """
    rows, used = [list(row) for row in rows], []
    for column in order:
        done = len(used)
        pivot = next((i for i in range(done, len(rows)) if rows[i][column]), None)
        if pivot is None:
            continue
        rows[done], rows[pivot] = rows[pivot], rows[done]
        rows = [add(row, rows[done]) if i != done and row[column] else row for i, row in enumerate(rows)]
        used.append(column)
    return rows, used


def generator_matrix(checks):
    """Eight codewords that generate the code: a basis of the words that pass every check."""
    reduced, used = reduce_rows(checks, range(POSITIONS))
    free = [column for column in range(POSITIONS) if column not in used]
    matrix = []
    for column in free:
        row = [0] * POSITIONS
        row[column] = 1
        for check, pivot in zip(reduced, used):
            row[pivot] = check[column]
        matrix.append(row)
    return matrix


CHECKS = parity_check()
GENERATOR = generator_matrix(CHECKS)


# ---- One game ---------------------------------------------------------------


def combine(message, rows):
    """Add the rows whose message bit is 1. This is the vector-matrix product over bits."""
    total = [0] * POSITIONS
    for bit, row in zip(message, rows):
        if bit:
            total = add(total, row)
    return total


def random_bits(count):
    value = secrets.randbits(count)
    return [value >> i & 1 for i in range(count)]


def new_shuffle():
    order = list(range(POSITIONS))
    secrets.SystemRandom().shuffle(order)
    return order


def scramble():
    """Bob's public key S * G * P, and the column order P, which he keeps secret."""
    while True:
        mixer = [random_bits(ROWS) for _ in range(ROWS)]
        if len(reduce_rows(mixer, range(ROWS))[1]) == ROWS:  # S must be invertible
            break
    order = new_shuffle()
    mixed = [combine(row, GENERATOR) for row in mixer]
    return [[row[source] for source in order] for row in mixed], order


def encrypt_once():
    """A new public key, a new message and a new error vector."""
    public_key, order = scramble()
    flipped = secrets.SystemRandom().sample(range(POSITIONS), ERROR_WEIGHT)
    error = [int(position in flipped) for position in range(POSITIONS)]
    ciphertext = add(combine(random_bits(ROWS), public_key), error)
    return Encryption(public_key, order, error, ciphertext)


def is_codeword(sent, word):
    """Bob undoes his column order. A codeword then passes all eight checks."""
    own = [0] * POSITIONS
    for position, source in enumerate(sent.order):
        own[source] = word[position]
    return all(sum(a & b for a, b in zip(check, own)) % 2 == 0 for check in CHECKS)


def ones(bits):
    return [position for position, bit in enumerate(bits) if bit]


def places(positions):
    """Write positions as words: "position 6" or "positions 1, 4 and 6"."""
    if len(positions) == 1:
        return f"position {positions[0]}"
    return f"positions {', '.join(map(str, positions[:-1]))} and {positions[-1]}"


def judge(vectors, sent, shuffles):
    """Check the four conditions of a win and name the first one that failed."""
    tries = len(shuffles)
    if not shuffles:
        return Result(False, "No shuffle, so no try", "this exercise asks for information-set decoding, and each try starts with oracle.shuffle()")
    if len(vectors) != tries:
        return Result(
            False,
            "Not one vector for each shuffle",
            f"{tries} {'shuffle' if tries == 1 else 'shuffles'}, but {len(vectors)} {'vector' if len(vectors) == 1 else 'vectors'}; return one vector for each shuffle, in the order of the shuffles",
        )
    for number, vector in enumerate(vectors, 1):
        if not is_codeword(sent, add(sent.ciphertext, vector)):
            return Result(False, "A vector does not give a codeword", f"flipping the ones of vector number {number} in the ciphertext does not give a codeword; vector number 1 belongs to your first shuffle")
    information_sets = [sorted(reduce_rows(sent.public_key, order)[1]) for order in shuffles]
    for number, (vector, trusted) in enumerate(zip(vectors, information_sets), 1):
        clash = [position for position in trusted if vector[position]]
        if clash:
            return Result(
                False,
                "A vector does not fit its shuffle",
                f"the information set of shuffle number {number} is {', '.join(map(str, trusted))}; your vector must have only zeros there, but it has a one at {places(clash)}",
            )
    returned = ones(vectors[-1])
    if len(returned) != ERROR_WEIGHT:
        wrong = [position for position in information_sets[-1] if sent.error[position]]
        return Result(
            False,
            "The last try contains an error",
            f"the vector of your last shuffle has {len(returned)} ones, not {ERROR_WEIGHT}; the information set of this shuffle contains an error at {places(wrong)}",
        )
    return Result(True, "Error vector recovered", f"bits {' and '.join(map(str, returned))} were flipped, found with {tries} {'try' if tries == 1 else 'tries'}")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, sent=None, shuffles=()):
        self._sent = sent or encrypt_once()
        self._planned = list(shuffles)
        self._calls = 0
        self._shuffles = []

    def info(self, *arguments):
        """The public facts: the public key, the ciphertext and the error weight."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to oracle.info()")
        _refuse_arguments("info", arguments)
        return {
            "public_key": [list(row) for row in self._sent.public_key],
            "ciphertext": list(self._sent.ciphertext),
            "error_weight": ERROR_WEIGHT,
        }

    def shuffle(self, *arguments):
        """One try: the positions 0 to 15 in a new random order."""
        if len(self._shuffles) == TRY_LIMIT:
            raise RuntimeError(f"over budget: this game allows {TRY_LIMIT} calls to oracle.shuffle()")
        _refuse_arguments("shuffle", arguments)
        order = self._planned.pop(0) if self._planned else new_shuffle()
        self._shuffles.append(list(order))
        return list(order)

    def finish(self, answer):
        return judge(_read_vectors(answer), self._sent, self._shuffles)


def _refuse_arguments(name, arguments):
    # On the page, oracle.info([]) and oracle.info() look the same, so both are allowed here too.
    if arguments not in ((), ([],), ((),)):
        raise TypeError(f"call oracle.{name}() with nothing between the parentheses")


def _read_vectors(answer):
    wanted = f"recover(oracle) must return a list of vectors, one for each shuffle. A vector is a list of {POSITIONS} numbers, each 0 or 1"
    if not isinstance(answer, (list, tuple)):
        raise TypeError(f"{wanted}. Your program returned something that is not a list.")
    if len(answer) > TRY_LIMIT:
        raise ValueError(f"{wanted}. Your list has {len(answer)} vectors, but a game has at most {TRY_LIMIT} shuffles.")
    for number, vector in enumerate(answer, 1):
        name = f"Vector number {number} in your list"
        if isinstance(vector, bytes):
            raise TypeError(f"{wanted}. {name} is a bytes value. Write list(...) around it to turn it into a list.")
        if not isinstance(vector, (list, tuple)):
            raise TypeError(f"{wanted}. {name} is not a list. If you have only one vector, return [vector].")
        if len(vector) != POSITIONS:
            raise ValueError(f"{wanted}. {name} has {len(vector)} {'item' if len(vector) == 1 else 'items'}.")
        for position, item in enumerate(vector):
            # The page reads 1.0 as 1, but it does not read True as 1.
            if isinstance(item, bool) or not isinstance(item, (int, float)) or item not in (0, 1):
                raise ValueError(f"{wanted}. {name} has something other than 0 or 1 at position {position}.")
    return [[int(item) for item in vector] for vector in answer]


def create_game(exercise):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    return Game()
