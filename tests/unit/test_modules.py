import pytest
import aiohttp
from unittest.mock import patch, AsyncMock, MagicMock
from scankit.modules.http_enum import HttpEnumModule
from scankit.modules.port_scan import PortScanModule
from scankit.core.module import Severity

@pytest.mark.asyncio
async def test_http_enum_success():
    module = HttpEnumModule()
    
    with patch("aiohttp.ClientSession.get") as mock_get:
        mock_resp = AsyncMock()
        mock_resp.status = 200
        mock_resp.headers = {"Server": "BadServer/1.0", "X-Powered-By": "PHP"}
        mock_get.return_value.__aenter__.return_value = mock_resp
        
        result = await module.run("example.com")
        
        assert len(result.vulnerabilities) >= 2
        assert any(v.title.startswith("Server Header") for v in result.vulnerabilities)

@pytest.mark.asyncio
async def test_port_scan_success():
    module = PortScanModule()
    
    # Mock asyncio.open_connection
    with patch("asyncio.open_connection", new_callable=AsyncMock) as mock_conn:
        mock_reader = AsyncMock()
        mock_reader.read.return_value = b"SSH-2.0-OpenSSH"
        mock_writer = AsyncMock()
        mock_conn.return_value = (mock_reader, mock_writer)
        
        result = await module.run("127.0.0.1")
        
        # We check all ports so it should be called multiple times
        assert mock_conn.call_count > 0
        # Should detect ports
        assert len(result.vulnerabilities) > 0
        assert "Open Ports Detected" in result.vulnerabilities[0].title
