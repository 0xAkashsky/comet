from timing import beats, combine, fraction


def save(position):
    # The display counts complete beats. Checkpoints also need the partial beat.
    return combine(beats(position), fraction(position))


def load_exact(saved):
    return saved


def load_display(saved):
    if beats(saved) == 0:
        return saved
    return combine(beats(saved), 0)
