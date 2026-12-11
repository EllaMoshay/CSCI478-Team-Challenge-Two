import random
import string
import struct
from md4 import MD4, collisions

# Search for two different 64-byte messages with the same MD4 hash.
# MD4 calls its four working values a, b, c, and d.

def F(x, y, z):
    return (x & y) | (~x & z)


def G(x, y, z):
    return (x & y) | (x & z) | (y & z)


def H(x, y, z):
    return x ^ y ^ z


def phi_zero(state_a, state_b, state_c, state_d, message_word, rotation):
    value = (state_a + F(state_b, state_c, state_d) + message_word) % 2**32
    return ((value << rotation) | (value >> (32 - rotation))) % 2**32


def phi_one(state_a, state_b, state_c, state_d, message_word, rotation):
    value = (state_a + G(state_b, state_c, state_d) + message_word + 0x5A827999) % 2**32
    return ((value << rotation) | (value >> (32 - rotation))) % 2**32


def phi_two(state_a, state_b, state_c, state_d, message_word, rotation):
    value = (state_a + H(state_b, state_c, state_d) + message_word + 0x6ED9EBA1) % 2**32
    return ((value << rotation) | (value >> (32 - rotation))) % 2**32


def reverse_phi_zero(output_word, input_a, input_b, input_c, input_d, rotation):
    """Find the message word that produces an output in round one."""
    rotated_back = (
        (output_word >> rotation) | (output_word << (32 - rotation))
    ) % 2**32
    return (rotated_back - input_a - F(input_b, input_c, input_d)) % 2**32

def single_step_modification(message_words, initial_state):
    """Set the first-round bit conditions and solve for each message word."""
    a, b, c, d = initial_state
    for word_index in range(0, 16, 4):
        old_a = a
        a = phi_zero(a, b, c, d, message_words[word_index], 3)
        a = collisions(word_index, a, b)
        message_words[word_index] = reverse_phi_zero(a, old_a, b, c, d, 3)

        old_d = d
        d = phi_zero(d, a, b, c, message_words[word_index + 1], 7)
        d = collisions(word_index + 1, d, a)
        message_words[word_index + 1] = reverse_phi_zero(d, old_d, a, b, c, 7)

        old_c = c
        c = phi_zero(c, d, a, b, message_words[word_index + 2], 11)
        c = collisions(word_index + 2, c, d)
        message_words[word_index + 2] = reverse_phi_zero(c, old_c, d, a, b, 11)

        old_b = b
        b = phi_zero(b, c, d, a, message_words[word_index + 3], 19)
        b = collisions(word_index + 3, b, c)
        message_words[word_index + 3] = reverse_phi_zero(b, old_b, c, d, a, 19)
    return message_words

def round_one_states(message_words, initial_state):
    """Save the first-round values as a1, d1, c1, b1, and so on."""
    initial_a, initial_b, initial_c, initial_d = initial_state
    a, b, c, d = initial_a, initial_b, initial_c, initial_d
    states = {
        "a0": initial_a,
        "b0": initial_b,
        "c0": initial_c,
        "d0": initial_d,
    }

    for step_number in range(4):
        first_word = 4 * step_number
        a = phi_zero(a, b, c, d, message_words[first_word], 3)
        states[f"a{step_number + 1}"] = a
        d = phi_zero(d, a, b, c, message_words[first_word + 1], 7)
        states[f"d{step_number + 1}"] = d
        c = phi_zero(c, d, a, b, message_words[first_word + 2], 11)
        states[f"c{step_number + 1}"] = c
        b = phi_zero(b, c, d, a, message_words[first_word + 3], 19)
        states[f"b{step_number + 1}"] = b
    return states


def multi_step_modification(message_words, initial_state):
    """Apply the second-round message changes described in the paper."""
    initial_a, initial_b, initial_c, initial_d = initial_state

    # Correct a5 while preserving the first-round chaining values after a2.
    for bit_number in (19, 26, 27, 29, 32):
        states = round_one_states(message_words, initial_state)
        a5 = phi_one(
            states["a4"], states["b4"], states["c4"], states["d4"],
            message_words[0], 3,
        )
        target_bit = ((states["c4"] >> 18) & 1) if bit_number == 19 else {
            26: 1, 27: 0, 29: 1, 32: 1
        }[bit_number]
        if ((a5 >> (bit_number - 1)) & 1) != target_bit:
            direction = -1 if ((a5 >> (bit_number - 1)) & 1) else 1
            message_words[0] = (
                message_words[0] + direction * (1 << (bit_number - 4))
            ) & 0xFFFFFFFF
            a1 = phi_zero(initial_a, initial_b, initial_c, initial_d, message_words[0], 3)
            message_words[1] = reverse_phi_zero(
                states["d1"], initial_d, a1, initial_b, initial_c, 7
            )
            message_words[2] = reverse_phi_zero(
                states["c1"], initial_c, states["d1"], a1, initial_b, 11
            )
            message_words[3] = reverse_phi_zero(
                states["b1"], initial_b, states["c1"], states["d1"], a1, 19
            )
            message_words[4] = reverse_phi_zero(
                states["a2"], a1, states["b1"], states["c1"], states["d1"], 3
            )

    # Correct d5 while restoring d2, c2, b2, and a3 using m5 through m8.
    for bit_number in (19, 26, 27, 29, 32):
        states = round_one_states(message_words, initial_state)
        a5 = phi_one(
            states["a4"], states["b4"], states["c4"], states["d4"],
            message_words[0], 3,
        )
        d5 = phi_one(
            states["d4"], a5, states["b4"], states["c4"], message_words[4], 5
        )
        target_word = a5 if bit_number == 19 else states["b4"]
        target_bit = (target_word >> (bit_number - 1)) & 1
        if ((d5 >> (bit_number - 1)) & 1) != target_bit:
            direction = -1 if ((states["a2"] >> (bit_number - 3)) & 1) else 1
            message_words[4] = (
                message_words[4] + direction * (1 << (bit_number - 6))
            ) & 0xFFFFFFFF
            new_a2 = phi_zero(
                states["a1"], states["b1"], states["c1"], states["d1"],
                message_words[4], 3,
            )
            message_words[5] = reverse_phi_zero(
                states["d2"], states["d1"], new_a2,
                states["b1"], states["c1"], 7,
            )
            message_words[6] = reverse_phi_zero(
                states["c2"], states["c1"], states["d2"],
                new_a2, states["b1"], 11,
            )
            message_words[7] = reverse_phi_zero(
                states["b2"], states["b1"], states["c2"],
                states["d2"], new_a2, 19,
            )
            message_words[8] = reverse_phi_zero(
                states["a3"], new_a2, states["b2"],
                states["c2"], states["d2"], 3,
            )

    # Table 2: correct c5 bits using a three-word partial collision.
    for bit_number in (26, 27, 29, 32):
        states = round_one_states(message_words, initial_state)
        a5 = phi_one(
            states["a4"], states["b4"], states["c4"], states["d4"],
            message_words[0], 3,
        )
        d5 = phi_one(
            states["d4"], a5, states["b4"], states["c4"], message_words[4], 5
        )
        c5 = phi_one(
            states["c4"], d5, a5, states["b4"], message_words[8], 9
        )
        if ((c5 >> (bit_number - 1)) & 1) == ((d5 >> (bit_number - 1)) & 1):
            continue
        message_words[5] = (message_words[5] + (1 << (bit_number - 17))) & 0xFFFFFFFF
        message_words[8] = (message_words[8] - (1 << (bit_number - 10))) & 0xFFFFFFFF
        message_words[9] = (message_words[9] - (1 << (bit_number - 10))) & 0xFFFFFFFF

    return message_words

# Use the MD4 implementation in md4.py.
def get_hash(message):
    if isinstance(message, str):
        message = message.encode("utf-8")
    return MD4(message)

def bits_in_string(prefix_bits):
    """Make a random 64-byte block that starts with the requested four bits."""
    if len(prefix_bits) != 4 or any(bit not in "01" for bit in prefix_bits):
        raise ValueError("Enter exactly four 0/1 bits")

    random_message = bytearray(random.getrandbits(8) for _ in range(64))
    random_message[0] = (int(prefix_bits, 2) << 4) | (random_message[0] & 0x0F)
    return bytes(random_message)

def other_string(first_message=None):
    """Make the differential partner for a 64-byte message."""
    if first_message is None:
        length = random.randint(1, 10)
        return "".join(random.choices(string.ascii_letters + string.digits, k=length))

    if isinstance(first_message, str):
        message_bytes = first_message.encode("utf-8")
    else:
        message_bytes = bytes(first_message)

    if len(message_bytes) != 64:
        raise ValueError("The MD4 differential partner needs a 64-byte block")

    message_words = []
    for byte_position in range(0, 64, 4):
        message_word = int.from_bytes(
            message_bytes[byte_position:byte_position + 4], "little"
        )
        message_words.append(message_word)

    # These three word changes are the MD4 difference used for the search.
    message_words[1] = (message_words[1] + 0x80000000) & 0xFFFFFFFF
    message_words[2] = (message_words[2] + 0x70000000) & 0xFFFFFFFF
    message_words[12] = (message_words[12] - 0x00010000) & 0xFFFFFFFF

    return b"".join(word.to_bytes(4, "little") for word in message_words)


def find_collision(bits_to_match, max_attempts=500000):
    "Try modified MD4 message pairs until a collision or attempt limit."
    if len(bits_to_match) != 4 or any(bit not in "01" for bit in bits_to_match):
        raise ValueError("Enter exactly four bits, using only 0 and 1")

    initial_state = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
    prefix_retries = 0

    for attempt in range(1, max_attempts + 1):
        candidate_block = bits_in_string(bits_to_match)
        message_words = list(struct.unpack("<16I", candidate_block))

        # Keep the requested prefix by requiring a1's bit to already match b0.
        a1 = phi_zero(*initial_state, message_words[0], 3)
        if ((a1 >> 6) & 1) != ((initial_state[1] >> 6) & 1):
            prefix_retries += 1
            continue

        message_words = single_step_modification(message_words, initial_state)
        message_words = multi_step_modification(message_words, initial_state)
        first_message = struct.pack("<16I", *message_words)

        leading_bits = format(first_message[0], "08b")[:4]
        if leading_bits != bits_to_match:
            prefix_retries += 1
            continue

        second_message = other_string(first_message)
        first_hash = get_hash(first_message).hexdigest()
        second_hash = get_hash(second_message).hexdigest()
        if first_message != second_message and first_hash == second_hash:
            return {
                "first_message": first_message,
                "second_message": second_message,
                "hash": first_hash,
                "attempts": attempt,
                "prefix_retries": prefix_retries,
            }

    return None


def main():
    bits_to_match = input("Enter a 4-bit string: ").strip()
    try:
        result = find_collision(bits_to_match)
    except ValueError as error:
        print(error)
        return

    if result is None:
        print("No collision found within the attempt limit. Please run again.")
        return

    print("String one (hex):", result["first_message"].hex())
    print("Hash one:", result["hash"])
    print("String two (hex):", result["second_message"].hex())
    print("Hash two:", result["hash"])
    print("Prefix matches:", format(result["first_message"][0], "08b")[:4] == bits_to_match)
    print("Messages differ:", result["first_message"] != result["second_message"])
    print("Hashes match:", get_hash(result["first_message"]).hexdigest() ==
          get_hash(result["second_message"]).hexdigest())
    print("Candidate attempts:", result["attempts"])
    print("Prefix retries:", result["prefix_retries"])


if __name__ == "__main__":
    main()
