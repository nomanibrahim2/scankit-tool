from abc import ABC, abstractmethod
from typing import List, Dict, Any
from dataclasses import dataclass
from enum import Enum

class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

@dataclass
class Vulnerability:
    title: str
    severity: Severity
    description: str
    evidence: str = ""
    remediation: str = ""
    cve_id: str = ""

@dataclass
class ModuleResult:
    module_name: str
    target: str
    vulnerabilities: List[Vulnerability]
    raw_data: Dict[str, Any]

class BaseModule(ABC):
    """Abstract base class for all scan modules."""
    
    name: str = "base_module"
    description: str = "Base module"

    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}

    @abstractmethod
    async def run(self, target: str) -> ModuleResult:
        """Run the module against the specific target."""
        pass
