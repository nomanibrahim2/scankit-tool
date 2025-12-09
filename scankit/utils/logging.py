import logging
import sys
from rich.logging import RichHandler

def setup_logging(verbose: bool = False):
    """Sets up structured logging."""
    level = logging.DEBUG if verbose else logging.INFO
    
    logging.basicConfig(
        level=level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(rich_tracebacks=True)]
    )

    # Silence noisy libraries
    logging.getLogger("asyncio").setLevel(logging.WARNING)
