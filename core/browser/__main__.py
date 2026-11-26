"""
CLI Entrypoint for Browser AI subsystem.
Allows running `python -m core.browser <url>`.
"""

import asyncio
from core.browser.browser_engine import run_cli

if __name__ == "__main__":
    asyncio.run(run_cli())
