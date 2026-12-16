import inspect

def args_of(fn):
    # ruleid: compat-py311-inspect-getargspec
    return inspect.getargspec(fn).args
