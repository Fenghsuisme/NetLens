import importlib.util

def has(name):
    return importlib.util.find_spec(name) is not None
