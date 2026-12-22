def add(a: list[int], b: list[int]) -> list[int]:
    """Add two rows of bits. Adding two bits is XOR: 1 + 1 = 0."""
    return [x ^ y for x, y in zip(a, b)]


def recover(oracle) -> list[list[int]]:
    info = oracle.info()
    public_key = info["public_key"]      # 8 rows, each a list of 16 bits
    ciphertext = info["ciphertext"]      # a list of 16 bits
    error_weight = info["error_weight"]  # how many bits were flipped

    print("public key:")
    for row in public_key:
        print("   ", *row)
    print("ciphertext:")
    print("   ", *ciphertext)

    vectors = []  # one vector for each shuffle, in the order of the shuffles

    order = oracle.shuffle()  # one try: the positions 0 to 15 in a new random order
    print("order of this try:", *order)

    # TODO: find the vector of this shuffle, a list of 16 bits. The last vector in your list
    # must be the error vector, with a 1 at each flipped position.
    # For now this vector says that no bit was flipped, so the program never wins.
    vector = [0] * 16
    vectors.append(vector)

    return vectors
