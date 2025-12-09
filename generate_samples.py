import sys
from pathlib import Path
sys.path.append(str(Path(__file__).parent.parent.parent))

from scankit.utils.report import ReportGenerator
from scankit.core.module import ModuleResult, Vulnerability, Severity

def generate_samples():
    results = [
        ModuleResult(
            module_name="port_scan",
            target="192.168.1.100",
            vulnerabilities=[
                Vulnerability(
                    title="Open Ports Detected: 80, 22",
                    severity=Severity.INFO,
                    description="Found 2 open ports.",
                    evidence="Ports: 80, 22"
                )
            ],
            raw_data={"ports": {80: "open", 22: "open"}}
        ),
        ModuleResult(
            module_name="http_enum",
            target="192.168.1.100",
            vulnerabilities=[
                Vulnerability(
                    title="Server Header Disclosure: Apache/2.4.49",
                    severity=Severity.LOW,
                    description="The server reveals its software version.",
                    evidence="Header: Server: Apache/2.4.49",
                    remediation="Hide version."
                )
            ],
            raw_data={"url": "http://192.168.1.100"}
        ),
        ModuleResult(
            module_name="banner_fingerprint",
            target="192.168.1.100",
            vulnerabilities=[
                Vulnerability(
                    title="Vulnerable Service Detected: Apache/2.4.49",
                    severity=Severity.CRITICAL,
                    description="Apache Path Traversal",
                    cve_id="CVE-2021-41773",
                    evidence="Banner: Apache/2.4.49"
                )
            ],
            raw_data={}
        )
    ]
    
    samples_dir = Path("samples")
    samples_dir.mkdir(exist_ok=True)
    
    ReportGenerator.generate_json(results, samples_dir / "sample_report.json")
    ReportGenerator.generate_html(results, samples_dir / "sample_report.html")
    print("Samples generated.")

if __name__ == "__main__":
    generate_samples()
