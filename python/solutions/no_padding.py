"""Worked solution: combine the three copies to get m ** 3 exactly, then take its cube root.

Each ciphertext is the remainder of the same number, m ** 3, for a different modulus.
The Chinese Remainder Theorem finds the one number below n1 * n2 * n3 that has all
three remainders. m is smaller than each modulus, so m ** 3 is smaller than n1 * n2 * n3.
So the number we find is m ** 3 itself, and nothing was cut off.
"""


def recover(oracle) -> bytes:
    copies = [oracle.intercept() for _ in range(3)]
    moduli = [int(copy["n"]) for copy in copies]
    ciphertexts = [int(copy["c"]) for copy in copies]

    cube = combine(ciphertexts, moduli)
    m = cube_root(cube)
    return m.to_bytes((m.bit_length() + 7) // 8, "big")


def combine(remainders, moduli):
    """The Chinese Remainder Theorem: the one number with all these remainders."""
    product = 1
    for n in moduli:
        product *= n
    total = 0
    for c, n in zip(remainders, moduli):
        others = product // n  # a multiple of every modulus except this one
        inverse = pow(others, -1, n)  # others * inverse has the remainder 1 for this modulus
        total += c * others * inverse
    return total % product


def cube_root(number):
    """The largest whole number whose cube is not larger than `number`.

    number ** (1 / 3) would give a float, and a float keeps only about 16 digits.
    So we use whole numbers only, and halve the range until one candidate is left.
    """
    low, high = 0, 1
    while high**3 <= number:
        high *= 2
    while high - low > 1:
        middle = (low + high) // 2
        if middle**3 <= number:
            low = middle
        else:
            high = middle
    return low
