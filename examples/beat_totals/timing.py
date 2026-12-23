TICKS_PER_BEAT = 4


def beats(ticks):
    return ticks // TICKS_PER_BEAT


def fraction(ticks):
    return ticks % TICKS_PER_BEAT


def combine(whole, extra):
    return whole * TICKS_PER_BEAT + extra
