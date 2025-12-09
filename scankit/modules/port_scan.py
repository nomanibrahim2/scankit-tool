import asyncio
import socket
from typing import List, Tuple
from scankit.core.module import BaseModule, ModuleResult, Vulnerability, Severity

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5432, 6379, 8080]

class PortScanModule(BaseModule):
    name = "port_scan"
    description = "Scans for open common TCP ports and grabs banners."

    async def run(self, target: str) -> ModuleResult:
        open_ports = []
        raw_data = {"ports": {}}
        
        # Concurrency for port scanning specific to this target
        semaphore = asyncio.Semaphore(50) 

        async def check_port(port: int):
            async with semaphore:
                try:
                    conn = asyncio.open_connection(target, port)
                    reader, writer = await asyncio.wait_for(conn, timeout=1.5)
                    
                    # Banner grab
                    banner = ""
                    try:
                        # Send a little something to provoke a banner explicitly?
                        # Some services wait for input. Safe to send CRLF.
                        # However, to be purely passive/safe, maybe just wait.
                        # Let's try to read first.
                        data = await asyncio.wait_for(reader.read(1024), timeout=1.0)
                        banner = data.decode('utf-8', errors='ignore').strip()
                    except (asyncio.TimeoutError, Exception):
                        pass
                    
                    writer.close()
                    await writer.wait_closed()
                    
                    open_ports.append(port)
                    raw_data["ports"][port] = {"state": "open", "banner": banner}
                    
                except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                    pass

        await asyncio.gather(*[check_port(p) for p in COMMON_PORTS])
        
        vulns = []
        if open_ports:
            ports_str = ", ".join(map(str, sorted(open_ports)))
            vulns.append(Vulnerability(
                title=f"Open Ports Detected: {ports_str}",
                severity=Severity.INFO,
                description=f"Found {len(open_ports)} open ports on {target}.",
                evidence=f"Ports: {ports_str}"
            ))

        return ModuleResult(
            module_name=self.name,
            target=target,
            vulnerabilities=vulns,
            raw_data=raw_data
        )
