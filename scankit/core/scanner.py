import asyncio
import logging
from typing import List, Dict, Type
from scankit.core.module import BaseModule, ModuleResult

logger = logging.getLogger(__name__)

class Scanner:
    def __init__(self, targets: List[str], modules: List[Type[BaseModule]], concurrency: int = 5):
        self.targets = targets
        self.modules_classes = modules
        self.concurrency = concurrency
        self.results: List[ModuleResult] = []

    async def run(self):
        """Orchestrate the scanning process."""
        logger.info(f"Starting scan on {len(self.targets)} targets with {len(self.modules_classes)} modules.")
        
        # Instantiate modules
        # In a real app, we'd pass specific config to each
        loaded_modules = [cls() for cls in self.modules_classes]
        
        semaphore = asyncio.Semaphore(self.concurrency)

        async def scan_target(target: str):
            async with semaphore:
                logger.info(f"Scanning target: {target}")
                target_results = []
                for module in loaded_modules:
                    try:
                        logger.debug(f"Running module {module.name} on {target}")
                        result = await module.run(target)
                        self.results.append(result)
                    except Exception as e:
                        logger.error(f"Error running module {module.name} on {target}: {e}")
        
        tasks = [scan_target(t) for t in self.targets]
        await asyncio.gather(*tasks)
        
        logger.info("Scan completed.")
        return self.results
