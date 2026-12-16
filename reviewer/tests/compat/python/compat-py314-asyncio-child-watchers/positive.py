import asyncio

def setup(loop):
    # ruleid: compat-py314-asyncio-child-watchers
    w = asyncio.ThreadedChildWatcher()
    return w
