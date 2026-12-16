# ruleid: compat-py312-imp
import imp

def load(path):
    return imp.load_source('plugin', path)
