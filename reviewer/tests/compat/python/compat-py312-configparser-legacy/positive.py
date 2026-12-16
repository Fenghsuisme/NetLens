import configparser

def load(path):
    # ruleid: compat-py312-configparser-legacy
    cp = configparser.SafeConfigParser()
    with open(path) as f:
        # ruleid: compat-py312-configparser-legacy
        cp.readfp(f)
    return cp
