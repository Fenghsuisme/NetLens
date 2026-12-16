import wave


def marks(path):
    w = wave.open(path)
    # ruleid: compat-py315-wave-markers
    return w.getmarkers()
