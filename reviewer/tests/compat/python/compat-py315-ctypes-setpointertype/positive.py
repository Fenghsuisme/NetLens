import ctypes


def link(p, t):
    # ruleid: compat-py315-ctypes-setpointertype
    ctypes.SetPointerType(p, t)
