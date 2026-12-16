import importlib.util
import importlib

def load(path):
    spec = importlib.util.spec_from_file_location('plugin', path)
    return spec
