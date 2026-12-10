from Crypto.Hash import MD4  # pip install pycryptodome
import random
import string

# produce two strings (any length)
# one output string has the same bits as user input bits
# output strings need to produce the same md4 hash value
# currently works through brute force, optimize following logic from paper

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
    bits_to_match = input("Enter a 4-bit string: ")
    loop_counter = 0
    string_one = bits_in_string(bits_to_match)
    hash_one = get_hash(string_one)

    string_two = other_string()
    hash_two = get_hash(string_two)

    # while loop below is used to make strings + hashes until a collision occurs
    # should be replaced once we can force a collision
    '''
    while True:
        string_two = other_string()
        hash_two = get_hash(string_two)
        if hash_one.hexdigest() == hash_two.hexdigest():
            break
        else:
            loop_counter += 1
            continue
    '''
    print("String one: ", string_one.hex())
    print("Hash one: ", hash_one.hexdigest())
    print("String two: ", string_two)
    print("Hash two: ", hash_two.hexdigest())
    print("Number of loops: ", loop_counter)


if __name__ == "__main__":
    main()