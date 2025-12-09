import ipaddress
from pathlib import Path
from typing import List, Union

class TargetParser:
    """Parses and validates targets from various input formats."""

    @staticmethod
    def parse(targets: List[str]) -> List[str]:
        """
        Parse a list of target strings which can be IPs, CIDRs, or file paths.
        Returns a list of single IP addresses or hostnames.
        """
        validated_targets = []
        for target in targets:
            # Check if it's a file
            path = Path(target)
            if path.exists() and path.is_file():
                validated_targets.extend(TargetParser._parse_file(path))
            else:
                validated_targets.extend(TargetParser._parse_single(target))
        
        return sorted(list(set(validated_targets))) # Deduplicate

    @staticmethod
    def _parse_file(path: Path) -> List[str]:
        results = []
        try:
            with open(path, 'r') as f:
                lines = f.readlines()
            for line in lines:
                line = line.strip()
                if line and not line.startswith('#'):
                    results.extend(TargetParser._parse_single(line))
        except Exception as e:
            # In a real app we'd log this
            print(f"Error reading target file {path}: {e}")
        return results

    @staticmethod
    def _parse_single(target: str) -> List[str]:
        # Try to parse as CIDR
        if '/' in target:
            try:
                network = ipaddress.ip_network(target, strict=False)
                # Cap extremely large networks for safety?
                # For now, we trust the authorized user, but maybe issue a warning if > /16
                return [str(ip) for ip in network.hosts()]
            except ValueError:
                pass # Not a valid CIDR, treat as hostname/IP

        # Validating IP or Hostname is complex, for now we pass it through.
        # Ideally we'd try to resolve it here or validate IP format.
        return [target]
