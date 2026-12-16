import asyncio

async def echo(reader, writer):
    writer.write(await reader.read(100))
