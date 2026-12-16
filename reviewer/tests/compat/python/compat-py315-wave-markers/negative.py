import wave


def frames(path):
    w = wave.open(path)
    return w.getnframes()
