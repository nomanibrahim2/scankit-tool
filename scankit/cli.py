import typer
import asyncio
from typing import List, Optional
from pathlib import Path
from rich.console import Console
from rich.prompt import Confirm
from scankit.core.targets import TargetParser
from scankit.core.scanner import Scanner
from scankit.modules.port_scan import PortScanModule
from scankit.modules.http_enum import HttpEnumModule
from scankit.modules.banner_fingerprint import BannerFingerprintModule
from scankit.utils.logging import setup_logging
from scankit.utils.report import ReportGenerator

app = typer.Typer(help="Scankit: Authorized Vulnerability Scanner")
console = Console()

@app.command()
def scan(
    targets: List[str] = typer.Option(..., "--targets", "-t", help="Target IPs, CDIRs, or file paths."),
    confirm_authorized: bool = typer.Option(False, "--confirm-authorized", help="Confirm you have explicit permission to scan these targets."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Simulate scan without network traffic."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose logging."),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file for report."),
):
    """
    Run a vulnerability scan against specified targets.
    """
    setup_logging(verbose)

    # Authorization Check
    if not dry_run:
        if not confirm_authorized:
            console.print("[bold red]Authorization Required![/bold red]")
            console.print("You must verify that you have explicit written permission to scan the specified targets.")
            if not Confirm.ask("Do you have authorization to scan these targets?"):
                console.print("[red]Aborting scan due to lack of authorization.[/red]")
                raise typer.Exit(code=1)
            # If interactive user says yes, we proceed.
            console.print("[green]Authorization confirmed.[/green]")

    # Parse Targets
    target_list = TargetParser.parse(targets)
    if not target_list:
        console.print("[yellow]No valid targets found.[/yellow]")
        raise typer.Exit(code=1)

    console.print(f"Scanning {len(target_list)} unique targets...")
    
    if dry_run:
        console.print("[yellow]DRY RUN MODE: No packets will be sent.[/yellow]")
        # Mock scan logic here for now
        console.print("Simulating scan...")
        return

    # Initialize and run Scanner
    modules = [PortScanModule, HttpEnumModule, BannerFingerprintModule]
    scanner = Scanner(targets=target_list, modules=modules)
    console.print(f"[bold]Starting scan on: {target_list}[/bold]")
    
    # We need to run the async runner from sync Typer
    results = asyncio.run(scanner.run())
    
    # Simple Print Results
    for res in results:
        console.print(f"\n[bold blue]--- Results for {res.target} ({res.module_name}) ---[/bold blue]")
        for vuln in res.vulnerabilities:
            color = "red" if vuln.severity in ["HIGH", "CRITICAL"] else "yellow"
            console.print(f"[{color}][{vuln.severity}] {vuln.title}[/{color}]")
            console.print(f"  {vuln.description}")

    if output:
        json_path = output.with_suffix(".json")
        html_path = output.with_suffix(".html")
        ReportGenerator.generate_json(results, json_path)
        ReportGenerator.generate_html(results, html_path)
        console.print(f"[green]Reports saved to {json_path} and {html_path}[/green]")

    console.print("[bold green]Scan complete.[/bold green]")

@app.command()
def list_plugins():
    """List available scan plugins."""
    console.print("Plugins not yet implemented.")

if __name__ == "__main__":
    app()
