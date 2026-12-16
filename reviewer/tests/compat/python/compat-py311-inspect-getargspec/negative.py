import inspect

def args_of(fn):
    return list(inspect.signature(fn).parameters)
