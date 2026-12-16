from collections.abc import Buffer
import typing


# ruleid: compat-py315-bytestring-deprecated
def size(b: typing.ByteString) -> int:
    return len(b)
