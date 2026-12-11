from Crypto.Hash import MD4  # pip install pycryptodome
import random
import string
import struct
from md4 import collisions, zero, one, same

# produce two strings (any length)
# one output string has the same bits as user input bits
# output strings need to produce the same md4 hash value
# currently works through brute force, optimize following logic from paper

def F(x, y, z): #from paper
    return (x & y) | (~x & z)


def G(x, y, z): #from paper
    return (x & y) | (x & z) | (y & z)


def H(x, y, z): #from paper
    return x ^ y ^ z


def phi_zero(a, b, c, d, m, s): #from paper
    x = (a + F(b, c, d) + m) % 2**32
    return ((x << s) | (x >> (32 - s))) % 2**32


def phi_one(a, b, c, d, m, s): #from paper
    x = (a + G(b, c, d) + m + 0x5A827999) % 2**32
    return ((x << s) | (x >> (32 - s))) % 2**32


def phi_two(a, b, c, d, m, s): #from paper
    x = (a + H(b, c, d) + m + 0x6ED9EBA1) % 2**32
    return ((x << s) | (x >> (32 - s))) % 2**32


def b_phi(d1, d0, a1, b0, c0, s): #from paper
    d1 = ((d1 >> s) | (d1 << (32 - s))) % 2**32
    return (d1 - d0 - F(a1, b0, c0)) % 2**32

def single_step_modification(m, a, b, c, d): # from paper
    for i in range(0, 16, 4):
        a0 = a
        a = phi_zero(a, b, c, d, m[i], 3)
        a = collisions(i, a, b)
        m[i] = b_phi(a, a0, b, c, d, 3)

        d0 = d
        d = phi_zero(d, a, b, c, m[i + 1], 7)
        d = collisions(i + 1, d, a)
        m[i + 1] = b_phi(d, d0, a, b, c, 7)

        c0 = c
        c = phi_zero(c, d, a, b, m[i + 2], 11)
        c = collisions(i + 2, c, d)
        m[i + 2] = b_phi(c, c0, d, a, b, 11)

        b0 = b
        b = phi_zero(b, c, d, a, m[i + 3], 19)
        b = collisions(i + 3, b, c)
        m[i + 3] = b_phi(b, b0, c, d, a, 19)
    return m

def multi_step_modification(m, a0, b0, c0, d0):
    a_array = [19, 26, 27, 29, 32]
    d_array = [19, 26, 27, 29]

    a1 = phi_zero(a0, b0, c0, d0, m[0], 3)
    d1 = phi_zero(d0, a1, b0, c0, m[1], 7)
    c1 = phi_zero(c0, d1, a1, b0, m[2], 11)
    b1 = phi_zero(b0, c1, d1, a1, m[3], 19)

    a2 = phi_zero(a1, b1, c1, d1, m[4], 3)
    d2 = phi_zero(d1, a2, b1, c1, m[5], 7)
    c2 = phi_zero(c1, d2, a2, b1, m[6], 11)
    b2 = phi_zero(b1, c2, d2, a2, m[7], 19)

    a3 = phi_zero(a2, b2, c2, d2, m[8], 3)
    d3 = phi_zero(d2, a3, b2, c2, m[9], 7)
    c3 = phi_zero(c2, d3, a3, b2, m[10], 11)
    b3 = phi_zero(b2, c3, d3, a3, m[11], 19)

    a4 = phi_zero(a3, b3, c3, d3, m[12], 3)
    d4 = phi_zero(d3, a4, b3, c3, m[13], 7)
    c4 = phi_zero(c3, d4, a4, b3, m[14], 11)
    b4 = phi_zero(b3, c4, d4, a4, m[15], 19)

    for i in a_array:
        a5 = phi_one(a4, b4, c4, d4, m[0], 3)

        if i == 19:
            bingo = same(a5, c4, 19)
        elif i == 27:
            bingo = zero(a5, 27)
        else:
            bingo = one(a5, i)

        if a5 == bingo:
            continue

        if a5 & 2 ** (i - 1):
            m[0] = (m[0] - 2 ** (i - 4)) % 2**32
        else:
            m[0] = (m[0] + 2 ** (i - 4)) % 2**32

        a1 = phi_zero(a0, b0, c0, d0, m[0], 3)
        m[1] = b_phi(d1, d0, a1, b0, c0, 7)
        m[2] = b_phi(c1, c0, d1, a1, b0, 11)
        m[3] = b_phi(b1, b0, c1, d1, a1, 19)
        m[4] = b_phi(a2, a1, b1, c1, d1, 3)

    for i in d_array:
        d5 = phi_one(d4, a5, b4, c4, m[4], 5)

        if i == 19:
            bingo = same(d5, a5, 19)
        else:
            bingo = same(d5, b4, i)

        if d5 == bingo:
            continue

        if a2 & 2 ** (i - 3):
            m[4] = (m[4] - 2 ** (i - 6)) % 2**32
        else:
            m[4] = (m[4] + 2 ** (i - 6)) % 2**32

        a2 = phi_zero(a1, b1, c1, d1, m[4], 3)
        m[5] = b_phi(d2, d1, a2, b1, c1, 7)
        m[6] = b_phi(c2, c1, d2, a2, b1, 11)
        m[7] = b_phi(b2, b1, c2, d2, a2, 19)
        m[8] = b_phi(a3, a2, b2, c2, d2, 3)

    return m

# create a hash value based on given string
# needs to be replaced with manual calculation so that we can find a faster collision
def get_hash(msg):
    if isinstance(msg, str):
        msg = msg.encode('utf-8')
    hash_value = MD4.new()
    hash_value.update(msg)
    return hash_value

# Make a 64-byte candidate block with the requested first nibble.
# The block is returned as bytes so arbitrary prefix bits are preserved exactly.
def bits_in_string(bits):
    if len(bits) != 4 or any(bit not in "01" for bit in bits):
        raise ValueError("Enter exactly four 0/1 bits")

    message = bytearray(random.getrandbits(8) for _ in range(64))
    message[0] = (int(bits, 2) << 4) | (message[0] & 0x0F)
    return bytes(message)

# When given a 64-byte block, return its differential partner from Table 5.
def other_string(string_one=None):
    if string_one is None:
        length = random.randint(1, 10)
        string_two = ''.join(random.choices(string.ascii_letters + string.digits, k=length))
        return string_two

    if isinstance(string_one, str):
        message = string_one.encode('utf-8')
    else:
        message = bytes(string_one)

    if len(message) != 64:
        raise ValueError("The MD4 differential partner needs a 64-byte block")

    words = []
    for offset in range(0, 64, 4):
        words.append(int.from_bytes(message[offset:offset + 4], "little"))

    # Table 5 message difference, with 32-bit modular arithmetic.
    words[1] = (words[1] + 0x80000000) & 0xFFFFFFFF
    words[2] = (words[2] + 0x70000000) & 0xFFFFFFFF
    words[12] = (words[12] - 0x00010000) & 0xFFFFFFFF

    return b"".join(word.to_bytes(4, "little") for word in words)


def main():
    # input expected: binary values (ex. 0101, 1110, etc.)
    bits_to_match = input("Enter a 4-bit string: ").strip()
    if len(bits_to_match) != 4 or any(bit not in "01" for bit in bits_to_match):
        print("Please enter exactly four bits, using only 0 and 1.")
        return

    loop_counter = 0

    # Apply the first-round conditions until the modified block still has
    # the requested prefix. The differential partner keeps word 0 unchanged.
    while True:
        random_block = bits_in_string(bits_to_match)
        message_words = list(struct.unpack("<16I", random_block))
        message_words = single_step_modification(
            message_words,
            0x67452301,
            0xEFCDAB89,
            0x98BADCFE,
            0x10325476,
        )
        string_one = struct.pack("<16I", *message_words)
        if format(string_one[0], "08b")[:4] == bits_to_match:
            break
        loop_counter += 1

    string_two = other_string(string_one)
    hash_one = get_hash(string_one)
    hash_two = get_hash(string_two)

    print("String one (hex):", string_one.hex())
    print("Hash one:", hash_one.hexdigest())
    print("String two (hex):", string_two.hex())
    print("Hash two:", hash_two.hexdigest())
    print("Prefix matches:", format(string_one[0], "08b")[:4] == bits_to_match)
    print("Messages differ:", string_one != string_two)
    print("Hashes match:", hash_one.hexdigest() == hash_two.hexdigest())
    print("Prefix retries:", loop_counter)


if __name__ == "__main__":
    main()
