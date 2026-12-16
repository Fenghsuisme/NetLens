import pkgutil

def has(name):
    # ruleid: compat-py314-pkgutil-find-loader
    return pkgutil.find_loader(name) is not None
