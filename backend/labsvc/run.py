"""Entry point for lab containers.

    python -m labsvc.run node web-01      # a lab node (binds 0.0.0.0, real ports)
    python -m labsvc.run collector        # mon-01 log collector
"""
from __future__ import annotations

import asyncio
import logging
import os
import sys

from .node import run_collector, run_node
from .topology import COLLECTOR_PORT, NODES


async def main() -> None:
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
    token = os.environ.get("LAB_CONTROL_TOKEN", "")
    if len(token) < 16:
        sys.exit("LAB_CONTROL_TOKEN must be set (>=16 chars)")
    role = sys.argv[1] if len(sys.argv) > 1 else ""
    if role == "node":
        node_id = sys.argv[2]
        if node_id not in NODES or NODES[node_id].get("virtual"):
            sys.exit(f"unknown node {node_id}")
        collector = os.getenv("COLLECTOR_URL", f"http://{NODES['mon-01']['ip']}:{COLLECTOR_PORT}/ingest")
        await run_node(node_id, "0.0.0.0", 0, token, collector)
    elif role == "collector":
        await run_collector("0.0.0.0", 0, token, os.getenv("BACKEND_INTERNAL_URL", "http://10.66.0.2:8000"),
                            syslog=os.getenv("WAZUH_SYSLOG") or None)
    else:
        sys.exit(__doc__)
    logging.getLogger("labsvc").info("lab service %s started", " ".join(sys.argv[1:]))
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
