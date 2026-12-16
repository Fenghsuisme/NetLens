from pathlib import Path


def safe(name):
    # ruleid: compat-py315-pathlib-is-reserved
    return not Path(name).is_reserved()
