from collections.abc import Buffer


def size(b: Buffer) -> int:
    return len(memoryview(b))
