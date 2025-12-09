import aiohttp
import asyncio
from typing import List
from scankit.core.module import BaseModule, ModuleResult, Vulnerability, Severity

class HttpEnumModule(BaseModule):
    name = "http_enum"
    description = "Enumerates HTTP headers and checks for common files."

    async def run(self, target: str) -> ModuleResult:
        vulns = []
        raw_data = {}
        
        # Determine protocol schemes to try
        # Simple heuristic: try http, if it works good, else https.
        # Ideally we'd scan both port 80 and 443. 
        urls = [f"http://{target}", f"https://{target}"]
        
        async with aiohttp.ClientSession() as session:
            for url in urls:
                try:
                    async with session.get(url, timeout=3, ssl=False) as response:
                        headers = dict(response.headers)
                        raw_data[url] = {
                            "status": response.status,
                            "headers": headers
                        }
                        
                        # Check Server header
                        server = headers.get("Server")
                        if server:
                            vulns.append(Vulnerability(
                                title=f"Server Header Disclosure: {server}",
                                severity=Severity.LOW,
                                description="The server reveals its software version via the 'Server' header.",
                                evidence=f"URL: {url}\nHeader: Server: {server}",
                                remediation="Configure the server to suppress the 'Server' header."
                            ))
                        
                        # Check X-Powered-By
                        x_powered = headers.get("X-Powered-By")
                        if x_powered:
                             vulns.append(Vulnerability(
                                title=f"Technology Disclosure: {x_powered}",
                                severity=Severity.LOW,
                                description="The server reveals technology usage via 'X-Powered-By'.",
                                evidence=f"URL: {url}\nHeader: X-Powered-By: {x_powered}"
                            ))

                        # Check robots.txt
                        robots_url = f"{url}/robots.txt"
                        async with session.get(robots_url, timeout=3, ssl=False) as r2:
                            if r2.status == 200:
                                raw_data[url]["robots.txt"] = "Found"
                                vulns.append(Vulnerability(
                                    title="Robots.txt Found",
                                    severity=Severity.INFO,
                                    description="A robots.txt file was found. Review for sensitive paths.",
                                    evidence=f"URL: {robots_url}"
                                ))

                except Exception as e:
                    raw_data[url] = {"error": str(e)}
        
        return ModuleResult(
            module_name=self.name,
            target=target,
            vulnerabilities=vulns,
            raw_data=raw_data
        )
