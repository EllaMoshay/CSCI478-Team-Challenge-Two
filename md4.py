

def zero(x, i):
    if x & 2 ** (i - 1):
        x -= 2 ** (i - 1)
    return x

def one(x, i):
    return zero(x, i) + 2 ** (i - 1)


def same(x, y, i):
    return zero(x, i) + (y & 2 ** (i - 1))


def round1_conditions(step, x, b):
    if step == 0:  # a1
        x = same(x, b, 7)

    elif step == 1:  # d1
        x = zero(x, 7)
        x = same(x, b, 8)
        x = same(x, b, 11)

    elif step == 2:  # c1
        x = one(x, 7)
        x = one(x, 8)
        x = zero(x, 11)
        x = same(x, b, 26)

    elif step == 3:  # b1
        x = one(x, 7)
        x = zero(x, 8)
        x = zero(x, 11)
        x = zero(x, 26)

    elif step == 4:  # a2
        x = one(x, 8)
        x = one(x, 11)
        x = zero(x, 26)
        x = same(x, b, 14)

    elif step == 5:  # d2
        x = zero(x, 14)
        x = same(x, b, 19)
        x = same(x, b, 20)
        x = same(x, b, 21)
        x = same(x, b, 22)
        x = one(x, 26)

    elif step == 6:  # c2
        x = same(x, b, 13)
        x = zero(x, 14)
        x = same(x, b, 15)
        x = zero(x, 19)
        x = zero(x, 20)
        x = one(x, 21)
        x = zero(x, 22)

    elif step == 7:  # b2
        x = one(x, 13)
        x = one(x, 14)
        x = zero(x, 15)
        x = same(x, b, 17)
        x = zero(x, 19)
        x = zero(x, 20)
        x = zero(x, 21)
        x = zero(x, 22)

    elif step == 8:  # a3
        x = one(x, 13)
        x = one(x, 14)
        x = one(x, 15)
        x = zero(x, 17)
        x = zero(x, 19)
        x = zero(x, 20)
        x = zero(x, 21)
        x = one(x, 22)
        x = same(x, b, 23)
        x = same(x, b, 26)

    elif step == 9:  # d3
        x = one(x, 13)
        x = one(x, 14)
        x = one(x, 15)
        x = zero(x, 17)
        x = zero(x, 20)
        x = one(x, 21)
        x = one(x, 22)
        x = zero(x, 23)
        x = one(x, 26)
        x = same(x, b, 30)

    elif step == 10:  # c3
        x = one(x, 17)
        x = zero(x, 20)
        x = zero(x, 21)
        x = zero(x, 22)
        x = zero(x, 23)
        x = zero(x, 26)
        x = one(x, 30)
        x = same(x, b, 32)

    elif step == 11:  # b3
        x = zero(x, 20)
        x = one(x, 21)
        x = one(x, 22)
        x = same(x, b, 23)
        x = one(x, 26)
        x = zero(x, 30)
        x = zero(x, 32)

    elif step == 12:  # a4
        x = zero(x, 23)
        x = zero(x, 26)
        x = same(x, b, 27)
        x = same(x, b, 29)
        x = one(x, 30)
        x = zero(x, 32)

    elif step == 13:  # d4
        x = zero(x, 23)
        x = zero(x, 26)
        x = one(x, 27)
        x = one(x, 29)
        x = zero(x, 30)
        x = one(x, 32)

    elif step == 14:  # c4
        x = same(x, b, 19)
        x = one(x, 23)
        x = one(x, 26)
        x = zero(x, 27)
        x = zero(x, 29)
        x = zero(x, 30)

    elif step == 15:  # b4
        x = zero(x, 19)
        x = same(x, b, 26)
        x = one(x, 27)
        x = one(x, 29)
        x = zero(x, 30)

    return x
