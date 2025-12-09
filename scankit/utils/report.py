import json
from pathlib import Path
from typing import List, Dict, Any
from datetime import datetime
from scankit.core.module import ModuleResult

class ReportGenerator:
    @staticmethod
    def generate_json(results: List[ModuleResult], output_path: Path):
        data = {
            "scan_time": datetime.now().isoformat(),
            "results": []
        }
        
        for res in results:
            data["results"].append({
                "module": res.module_name,
                "target": res.target,
                "vulnerabilities": [
                    {
                        "title": v.title,
                        "severity": v.severity,
                        "description": v.description,
                        "evidence": v.evidence,
                        "cve_id": v.cve_id,
                        "remediation": v.remediation
                    } for v in res.vulnerabilities
                ],
                "raw_data": res.raw_data
            })
            
        with open(output_path, "w") as f:
            json.dump(data, f, indent=2)
            
    @staticmethod
    def generate_html(results: List[ModuleResult], output_path: Path):
        # A very basic HTML report
        html = f"""
        <html>
        <head>
            <title>Scankit Report</title>
            <style>
                body {{ font-family: sans-serif; padding: 20px; }}
                .vuln {{ border: 1px solid #ccc; padding: 10px; margin-bottom: 10px; border-radius: 5px; }}
                .HIGH {{ border-left: 5px solid red; }}
                .CRITICAL {{ border-left: 5px solid darkred; }}
                .MEDIUM {{ border-left: 5px solid orange; }}
                .LOW {{ border-left: 5px solid yellow; }}
                .INFO {{ border-left: 5px solid blue; }}
            </style>
        </head>
        <body>
            <h1>Scankit Vulnerability Report</h1>
            <p>Generated: {datetime.now().isoformat()}</p>
        """
        
        for res in results:
            html += f"<h2>Target: {res.target} (Module: {res.module_name})</h2>"
            if not res.vulnerabilities:
                html += "<p>No vulnerabilities found.</p>"
            for v in res.vulnerabilities:
                html += f"""
                <div class="vuln {v.severity}">
                    <h3>[{v.severity}] {v.title}</h3>
                    <p>{v.description}</p>
                    <p><strong>Evidence:</strong> <pre>{v.evidence}</pre></p>
                    {f"<p><strong>Remediation:</strong> {v.remediation}</p>" if v.remediation else ""}
                    {f"<p><strong>CVE:</strong> {v.cve_id}</p>" if v.cve_id else ""}
                </div>
                """
        
        html += "</body></html>"
        
        with open(output_path, "w") as f:
            f.write(html)
