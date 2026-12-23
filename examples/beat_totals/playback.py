from checkpoint import save, load_exact, load_display as restore


def continuous(state, ticks):
    position = load_exact(state)
    return save(position + ticks)


def interrupted(state, ticks):
    # This version mistakenly resumes from the rounded display position.
    position = restore(state)
    return save(position + ticks)
