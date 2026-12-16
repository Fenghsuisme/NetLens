import asyncio

# ruleid: compat-py311-asyncio-coroutine
@asyncio.coroutine
def fetch():
    yield from asyncio.sleep(1)
