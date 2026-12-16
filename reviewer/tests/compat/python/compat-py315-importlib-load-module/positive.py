import importlib.machinery


def load(path):
    loader = importlib.machinery.SourceFileLoader("plugin", path)
    # ruleid: compat-py315-importlib-load-module
    return loader.load_module()
