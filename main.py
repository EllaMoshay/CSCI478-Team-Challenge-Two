from Crypto.Hash import MD4 # pip install pycryptodome
import random
import string

# produce two strings (any length)
# one output string has the same bits as user input bits
# output strings need to produce the same md4 hash value
# currently works through brute force, optimize following logic from paper

# create a hash value based on given string
# needs to be replaced with manual calculation so that we can find a faster collision
def get_hash(msg: str):
    hash_value = MD4.new()
    hash_value.update(msg.encode('utf-8'))
    return hash_value

# make strings until a one is produced with the required leading bits
# possibly change to generate random string and just replace leading bits instead
def bits_in_string(bits):
    length = random.randint(1, 10)
    while True:
        string_one = ''.join(random.choices(string.ascii_letters + string.digits, k=length))
        data = bytes(string_one, "utf-8")
        leading_bits = f'{data[0]:08b}'[:4]
        if bits ==leading_bits:
            break
        else:
            continue
    return string_one

# produces the other string, can be combined with other string generating function if we decide to append/replace leading bits instead
def other_string():
    length = random.randint(1, 10)
    string_two = ''.join(random.choices(string.ascii_letters + string.digits, k=length))
    return string_two

def main():
    # input expected: binary values (ex. 0101, 1110, etc.)
    bits_to_match = input("Enter a 4-bit string: ")
    loop_counter = 0
    string_one = bits_in_string(bits_to_match)
    hash_one = get_hash(string_one)

    while True:
        string_two = other_string()
        hash_two = get_hash(string_two)
        if hash_one.hexdigest() == hash_two.hexdigest():
            break
        else:
            loop_counter += 1
            continue

    print("String one: ", string_one)
    print("Hash one: ", hash_one.hexdigest())
    print("String two: ", string_two)
    print("Hash two: ", hash_two.hexdigest())
    print("Number of loops: ", loop_counter)
    

if __name__ == "__main__":
    main()