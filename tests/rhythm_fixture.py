def render(chunks, beat, carry):
    """Quantize a continuous rhythm delivered in chunks, retaining fractional beats."""
    position = 0
    remainder = 0
    notes = []
    for chunk in chunks:
        if not carry:
            remainder = 0
        for duration, pitch in chunk:
            beats, remainder = divmod(duration + remainder, beat)
            position += beats
            if pitch is not None:
                notes.append((position, pitch))
    return notes


def phrase():
    # The rest still advances the clock. The middle chunk is an empty delivery.
    return [[(5, 'C'), (2, None)], [], [(2, 'E'), (4, 'G')]]


def playback(carry):
    notes = render(phrase(), beat=4, carry=carry)
    # Chords share a beat. A misplaced note changes the chord as well as timing.
    groups = {}
    for beat, pitch in notes:
        groups.setdefault(beat, []).append(pitch)
    return [(beat, ''.join(chord)) for beat, chord in sorted(groups.items())]
