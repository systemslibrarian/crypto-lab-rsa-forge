"""Read a message that was sent to three recipients. You have no private key.

oracle.intercept() gives you the copy for the next recipient, as a dictionary:
    "recipient"  1, 2 or 3
    "n"          the public modulus of this recipient, as decimal text
    "e"          the public exponent, always 3
    "c"          the ciphertext, as decimal text
You can call it three times per game, once for each recipient.

In the first exercise there is no padding. The 30 characters of the message are read
as one large whole number, m = int.from_bytes(message, "big"), and for each recipient
c = m ** 3 % n.

Return the message as bytes. It has 30 characters: capital letters and digits.
"""


def recover(oracle) -> bytes:
    copy = oracle.intercept()
    n = int(copy["n"])  # Python calculates exactly with whole numbers of any size
    c = int(copy["c"])
    print("recipient", copy["recipient"])
    print("n =", n)
    print("c =", c)

    # TODO: find the number m. The tab Small Exponent Attack on the page shows the idea.
    # This line uses c, which is not the message.
    m = c

    # Turn the number back into bytes.
    return m.to_bytes((m.bit_length() + 7) // 8, "big")
