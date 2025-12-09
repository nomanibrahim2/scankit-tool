import pytest
from unittest.mock import AsyncMock
from scankit.core.scanner import Scanner
from scankit.core.module import BaseModule, ModuleResult

class MockModule(BaseModule):
    name = "mock"
    async def run(self, target: str) -> ModuleResult:
        return ModuleResult(self.name, target, [], {})

@pytest.mark.asyncio
async def test_scanner_run():
    module_cls = MockModule
    scanner = Scanner(targets=["127.0.0.1"], modules=[module_cls])
    results = await scanner.run()
    
    assert len(results) == 1
    assert results[0].module_name == "mock"
    assert results[0].target == "127.0.0.1"
