"""EventBridge-triggered AWS Config ingest Lambda."""

from __future__ import annotations

import json
import logging
import os

from audit_graph.ingest import ingest_config_item
from audit_graph.store import DynamoStore

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def handler(event, context):
    detail_type = event.get("detail-type") or event.get("detailType")
    if detail_type and detail_type != "Config Configuration Item Change":
        logger.info("Skipping event type %s", detail_type)
        return {"status": "skipped"}

    item = (event.get("detail") or {}).get("configurationItem") or event.get(
        "configurationItem"
    )
    if not item:
        logger.warning("Config event did not include a configuration item")
        return {"status": "malformed"}

    store = DynamoStore(os.environ["GRAPH_TABLE"])
    result = ingest_config_item(store, item)
    logger.info(
        "Config ingest result=%s resourceType=%s",
        result,
        item.get("resourceType"),
    )
    return {"status": result}
