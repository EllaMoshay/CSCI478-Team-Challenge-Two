

"MD4 helper functions and the Wang differential's message conditions."


_MASK = 0xFFFFFFFF


def _rotate_left(word_value, rotation):
    word_value &= _MASK
    return ((word_value << rotation) | (word_value >> (32 - rotation))) & _MASK


def md4_digest(message):
    """Return the standard MD4 digest for bytes or a byte-like message."""
    message_bytes = bytes(message)
    message_bit_length = (len(message_bytes) * 8) & 0xFFFFFFFFFFFFFFFF

    # Add MD4 padding so the message is made of 64-byte blocks.
    padded_message = message_bytes + b"\x80"
    padded_message += b"\x00" * ((56 - len(padded_message) % 64) % 64)
    padded_message += message_bit_length.to_bytes(8, "little")

    state_a = 0x67452301
    state_b = 0xEFCDAB89
    state_c = 0x98BADCFE
    state_d = 0x10325476

    round_one_shifts = (3, 7, 11, 19)
    round_two_shifts = (3, 5, 9, 13)
    round_three_shifts = (3, 9, 11, 15)

    for block_start in range(0, len(padded_message), 64):
        message_words = [
            int.from_bytes(padded_message[block_start + position:block_start + position + 4], "little")
            for position in range(0, 64, 4)
        ]
        a, b, c, d = state_a, state_b, state_c, state_d

        # The four register names move one place after each MD4 step.
        # Round 1 uses the message words in order.
        for step_number in range(16):
            function_value = (b & c) | (~b & d)
            step_result = _rotate_left(
                a + function_value + message_words[step_number],
                round_one_shifts[step_number % 4],
            )
            a, b, c, d = d, step_result, b, c

        # Round 2 uses the majority function and a different word order.
        round_two_word_order = (0, 4, 8, 12, 1, 5, 9, 13,
                                2, 6, 10, 14, 3, 7, 11, 15)
        for step_number, word_index in enumerate(round_two_word_order):
            function_value = (b & c) | (b & d) | (c & d)
            step_result = _rotate_left(
                a + function_value + message_words[word_index] + 0x5A827999,
                round_two_shifts[step_number % 4],
            )
            a, b, c, d = d, step_result, b, c

        # Round 3 uses XOR and the last word order.
        round_three_word_order = (0, 8, 4, 12, 2, 10, 6, 14,
                                  1, 9, 5, 13, 3, 11, 7, 15)
        for step_number, word_index in enumerate(round_three_word_order):
            function_value = b ^ c ^ d
            step_result = _rotate_left(
                a + function_value + message_words[word_index] + 0x6ED9EBA1,
                round_three_shifts[step_number % 4],
            )
            a, b, c, d = d, step_result, b, c

        # Add this block's result to the running hash state
        state_a = (state_a + a) & _MASK
        state_b = (state_b + b) & _MASK
        state_c = (state_c + c) & _MASK
        state_d = (state_d + d) & _MASK

    return b"".join(word.to_bytes(4, "little")
                    for word in (state_a, state_b, state_c, state_d))


class MD4:
    """A small object so main.py can ask for a digest or hex digest."""
    def __init__(self, message_bytes=b""):
        self._message_bytes = bytearray(message_bytes)

    def update(self, more_bytes):
        self._message_bytes.extend(more_bytes)

    def digest(self):
        return md4_digest(self._message_bytes)

    def hexdigest(self):
        return self.digest().hex()


# Bit positions start at 1 on the right side
def zero(word_value, bit_position):
    bit_mask = 2 ** (bit_position - 1)
    if word_value & bit_mask:
        word_value -= bit_mask
    return word_value

def one(word_value, bit_position):
    bit_mask = 2 ** (bit_position - 1)
    return zero(word_value, bit_position) + bit_mask


def same(word_value, reference_word, bit_position):
    bit_mask = 2 ** (bit_position - 1)
    return zero(word_value, bit_position) + (reference_word & bit_mask)


def collisions(step_number, value_to_set, previous_value):
    """Set the required bits for one step of the first round."""
    if step_number == 0:  # a1
        value_to_set = same(value_to_set, previous_value, 7)

    elif step_number == 1:  # d1
        value_to_set = zero(value_to_set, 7)
        value_to_set = same(value_to_set, previous_value, 8)
        value_to_set = same(value_to_set, previous_value, 11)

    elif step_number == 2:  # c1
        value_to_set = one(value_to_set, 7)
        value_to_set = one(value_to_set, 8)
        value_to_set = zero(value_to_set, 11)
        value_to_set = same(value_to_set, previous_value, 26)

    elif step_number == 3:  # b1
        value_to_set = one(value_to_set, 7)
        value_to_set = zero(value_to_set, 8)
        value_to_set = zero(value_to_set, 11)
        value_to_set = zero(value_to_set, 26)
        # These extra bits help with the later c5 correction.
        value_to_set = zero(value_to_set, 20)

    elif step_number == 4:  # a2
        value_to_set = one(value_to_set, 8)
        value_to_set = one(value_to_set, 11)
        value_to_set = zero(value_to_set, 26)
        value_to_set = same(value_to_set, previous_value, 14)
        for bit_number in (17, 18, 20, 23):
            value_to_set = same(value_to_set, previous_value, bit_number)

    elif step_number == 5:  # d2
        value_to_set = zero(value_to_set, 14)
        value_to_set = same(value_to_set, previous_value, 19)
        value_to_set = same(value_to_set, previous_value, 20)
        value_to_set = same(value_to_set, previous_value, 21)
        value_to_set = same(value_to_set, previous_value, 22)
        value_to_set = one(value_to_set, 26)
        for bit_number in (17, 18, 20, 23):
            value_to_set = zero(value_to_set, bit_number)

    elif step_number == 6:  # c2
        value_to_set = same(value_to_set, previous_value, 13)
        value_to_set = zero(value_to_set, 14)
        value_to_set = same(value_to_set, previous_value, 15)
        for bit_number in (17, 18, 20, 23):
            value_to_set = zero(value_to_set, bit_number)
        value_to_set = zero(value_to_set, 19)
        value_to_set = zero(value_to_set, 20)
        value_to_set = one(value_to_set, 21)
        value_to_set = zero(value_to_set, 22)

    elif step_number == 7:  # b2
        value_to_set = one(value_to_set, 13)
        value_to_set = one(value_to_set, 14)
        value_to_set = zero(value_to_set, 15)
        value_to_set = same(value_to_set, previous_value, 17)
        for bit_number in (18, 20, 23):
            value_to_set = zero(value_to_set, bit_number)
        value_to_set = zero(value_to_set, 19)
        value_to_set = zero(value_to_set, 20)
        value_to_set = zero(value_to_set, 21)
        value_to_set = zero(value_to_set, 22)

    elif step_number == 8:  # a3
        value_to_set = one(value_to_set, 13)
        value_to_set = one(value_to_set, 14)
        value_to_set = one(value_to_set, 15)
        value_to_set = zero(value_to_set, 17)
        value_to_set = zero(value_to_set, 19)
        value_to_set = zero(value_to_set, 20)
        value_to_set = zero(value_to_set, 21)
        value_to_set = one(value_to_set, 22)
        value_to_set = same(value_to_set, previous_value, 23)
        value_to_set = same(value_to_set, previous_value, 26)

    elif step_number == 9:  # d3
        value_to_set = one(value_to_set, 13)
        value_to_set = one(value_to_set, 14)
        value_to_set = one(value_to_set, 15)
        value_to_set = zero(value_to_set, 17)
        value_to_set = zero(value_to_set, 20)
        value_to_set = one(value_to_set, 21)
        value_to_set = one(value_to_set, 22)
        value_to_set = zero(value_to_set, 23)
        value_to_set = one(value_to_set, 26)
        value_to_set = same(value_to_set, previous_value, 30)

    elif step_number == 10:  # c3
        value_to_set = one(value_to_set, 17)
        value_to_set = zero(value_to_set, 20)
        value_to_set = zero(value_to_set, 21)
        value_to_set = zero(value_to_set, 22)
        value_to_set = zero(value_to_set, 23)
        value_to_set = zero(value_to_set, 26)
        value_to_set = one(value_to_set, 30)
        value_to_set = same(value_to_set, previous_value, 32)

    elif step_number == 11:  # b3
        value_to_set = zero(value_to_set, 20)
        value_to_set = one(value_to_set, 21)
        value_to_set = one(value_to_set, 22)
        value_to_set = same(value_to_set, previous_value, 23)
        value_to_set = one(value_to_set, 26)
        value_to_set = zero(value_to_set, 30)
        value_to_set = zero(value_to_set, 32)

    elif step_number == 12:  # a4
        value_to_set = zero(value_to_set, 23)
        value_to_set = zero(value_to_set, 26)
        value_to_set = same(value_to_set, previous_value, 27)
        value_to_set = same(value_to_set, previous_value, 29)
        value_to_set = one(value_to_set, 30)
        value_to_set = zero(value_to_set, 32)

    elif step_number == 13:  # d4
        value_to_set = zero(value_to_set, 23)
        value_to_set = zero(value_to_set, 26)
        value_to_set = one(value_to_set, 27)
        value_to_set = one(value_to_set, 29)
        value_to_set = zero(value_to_set, 30)
        value_to_set = one(value_to_set, 32)

    elif step_number == 14:  # c4
        value_to_set = same(value_to_set, previous_value, 19)
        value_to_set = one(value_to_set, 23)
        value_to_set = one(value_to_set, 26)
        value_to_set = zero(value_to_set, 27)
        value_to_set = zero(value_to_set, 29)
        value_to_set = zero(value_to_set, 30)

    elif step_number == 15:  # b4
        value_to_set = zero(value_to_set, 19)
        value_to_set = same(value_to_set, previous_value, 26)
        value_to_set = one(value_to_set, 27)
        value_to_set = one(value_to_set, 29)
        value_to_set = zero(value_to_set, 30)

    return value_to_set
