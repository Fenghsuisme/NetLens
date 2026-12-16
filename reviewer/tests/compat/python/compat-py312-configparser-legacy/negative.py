import configparser

def load(path, other):
    cp = configparser.ConfigParser()
    with open(path) as f:
        cp.read_file(f)
    other.readfp(f)
    return cp
