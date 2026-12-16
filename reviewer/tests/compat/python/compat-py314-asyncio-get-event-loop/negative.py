import asyncio

async def main():
    loop = asyncio.get_event_loop()
    return loop.time()

def run():
    return asyncio.run(main())
