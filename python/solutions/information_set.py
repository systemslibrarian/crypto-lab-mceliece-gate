TRIES = 64  # the game allows no more shuffles than this


def add(a: list[int], b: list[int]) -> list[int]:
    """Add two rows of bits. Adding two bits is XOR: 1 + 1 = 0."""
    return [x ^ y for x, y in zip(a, b)]


def codeword_from(public_key, word, order) -> list[int]:
    """Return the one codeword that equals `word` on the information set of this order."""
    rows = public_key
    codeword = [0] * len(word)
    for position in order:
        usable = [row for row in rows if row[position] == 1]
        if not usable:
            continue  # this column depends on the columns already used, so skip it
        # Use one of these rows now, and give every other row a 0 at this position.
        # Then the bit that is set here never changes again.
        chosen = usable[0]
        others = [row for row in rows if row != chosen]
        rows = [add(row, chosen) if row[position] == 1 else row for row in others]
        if codeword[position] != word[position]:
            codeword = add(codeword, chosen)
    return codeword


def recover(oracle) -> list[list[int]]:
    info = oracle.info()
    ciphertext = info["ciphertext"]
    vectors = []  # one vector for each shuffle

    for _ in range(TRIES):
        # Hope that the eight positions of this information set were not flipped.
        # If that is true, they fix the codeword that Alice sent.
        codeword = codeword_from(info["public_key"], ciphertext, oracle.shuffle())
        vector = add(ciphertext, codeword)  # a 1 where the two differ
        vectors.append(vector)

        # Two codewords differ in at least 5 positions. So a wrong try gives a vector
        # with 3 or more ones, and the right one is easy to recognize.
        if sum(vector) == info["error_weight"]:
            break

    return vectors  # the last one is the error vector
