"""SQS-triggered CloudTrail ingest Lambda."""

from __future__ import annotations

import json
import logging
import os

import boto3

from audit_graph.ingest import PayloadTooLarge, process_s3_notification, unwrap_sqs_records
from audit_graph.store import DynamoStore

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def handler(event, context):
    store = DynamoStore(os.environ["GRAPH_TABLE"])
    s3 = boto3.client("s3")
    include_read_only = os.environ.get("INCLUDE_READ_ONLY", "false").lower() == "true"
    failures = []

    records = event.get("Records") or []
    logger.info("Received %s SQS records", len(records))

    for record in records:
        message_id = record.get("messageId")
        try:
            notifications = unwrap_sqs_records({"Records": [record]})
            for notification in notifications:
                if notification.get("malformed"):
                    raise ValueError("malformed SQS notification")
                counts = process_s3_notification(
                    store,
                    notification,
                    s3,
                    include_read_only=include_read_only,
                )
                logger.info("Processed notification: %s", json.dumps(counts))
        except PayloadTooLarge:
            logger.exception(
                "Oversized CloudTrail object in SQS message %s; sending for retry",
                message_id,
            )
            if message_id:
                failures.append({"itemIdentifier": message_id})
        except Exception:
            logger.exception("Failed to process SQS message %s", message_id)
            if message_id:
                failures.append({"itemIdentifier": message_id})

    return {"batchItemFailures": failures}
