import asyncio

async def main():
    return 1

def run():
    # ruleid: compat-py314-asyncio-get-event-loop
    loop = asyncio.get_event_loop()
    return loop.run_until_complete(main())
