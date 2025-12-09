import pytest
import asyncio

# Setup asyncio for pytest
@pytest.fixture
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()
