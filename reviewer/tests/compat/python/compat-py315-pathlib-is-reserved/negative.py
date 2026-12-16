import os


def safe(name):
    return not os.path.isreserved(name)
