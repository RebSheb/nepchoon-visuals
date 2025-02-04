import json
import boto3
import os
from gremlin_python.driver import client
import logging
from datetime import datetime, UTC
from utils.graph_helpers import (
    sanitize_value,
    add_resource_relationship,
)

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def get_gremlin_client():
    """Create and return a Gremlin client."""
    neptune_endpoint = os.environ["NEPTUNE_ENDPOINT"]
    neptune_port = os.environ["NEPTUNE_PORT"]
    logger.info(
        f"Connecting to Neptune at wss://{neptune_endpoint}:{neptune_port}/gremlin"
    )
    return client.Client(f"wss://{neptune_endpoint}:{neptune_port}/gremlin", "g")


def process_config_item(g, config_item):
    """Process a single AWS Config item."""
    resource_type = config_item.get("resourceType")
    resource_id = config_item.get("resourceId")
    arn = config_item.get("ARN")
    configuration = config_item.get("configuration", {})
    relationships = config_item.get("relationships", [])
    tags = config_item.get("tags", {})
    account_id = config_item.get("accountId")
    region = config_item.get("awsRegion")

    logger.info(
        f"Processing config item: Type={resource_type}, ID={resource_id}, ARN={arn}"
    )

    if not arn:
        logger.warning("Skipping config item - no ARN provided")
        return

    # Create or update the resource vertex
    query = f"""
        g.V().hasLabel('Resource').has('arn', '{arn}')
        .fold()
        .coalesce(
            unfold(),
            addV('Resource')
                .property('arn', '{arn}')
        )
        .property('resourceType', '{resource_type}')
        .property('resourceId', '{resource_id}')
        .property('configuration', '{sanitize_value(json.dumps(configuration))}')
        .property('tags', '{sanitize_value(json.dumps(tags))}')
        .property('accountId', '{account_id}')
        .property('region', '{region}')
        .property('lastUpdated', '{datetime.now(UTC).isoformat()}')
        .property('configState', '{config_item.get('configurationItemStatus')}')
    """
    logger.info(f"Executing Gremlin query for resource: {query}")

    try:
        result = g.submit(query, {}).all().result()
        logger.info(f"Successfully updated/created vertex for ARN: {arn}")
        logger.debug(f"Query result: {result}")
    except Exception as e:
        logger.error(f"Error executing Gremlin query for ARN {arn}: {str(e)}")
        raise

    # Process all relationships from AWS Config
    logger.info(f"Processing {len(relationships)} relationships for ARN: {arn}")
    for relationship in relationships:
        related_resource_arn = relationship.get("resourceId")
        relationship_type = relationship.get("relationshipName")

        if related_resource_arn and relationship_type:
            logger.info(
                f"Adding relationship: {arn} --[{relationship_type}]--> {related_resource_arn}"
            )
            try:
                add_resource_relationship(
                    g, arn, related_resource_arn, relationship_type
                )
            except Exception as e:
                logger.error(
                    f"Error adding relationship {relationship_type} between {arn} and {related_resource_arn}: {str(e)}"
                )
                # Continue processing other relationships even if one fails
                continue


def handler(event, context):
    """Handle EventBridge events from AWS Config."""
    logger.info(f"Received event: {json.dumps(event, indent=2)}")

    g = None
    try:
        g = get_gremlin_client()

        # EventBridge events come in a different format than SQS
        if event.get("detail-type") == "Config Configuration Item Change":
            logger.info("Processing Config Configuration Item Change event")
            config_item = event.get("detail", {}).get("configurationItem")
            if config_item:
                process_config_item(g, config_item)
            else:
                logger.warning("No configuration item found in event")
        else:
            logger.info(f"Skipping non-Config event: {event.get('detail-type')}")

    except Exception as e:
        logger.error(f"Error processing Config event: {str(e)}", exc_info=True)
        raise e
    finally:
        if g:
            logger.info("Closing Gremlin client connection")
            g.close()

    logger.info("Successfully completed processing Config change")
    return {"statusCode": 200, "body": "Successfully processed Config change"}
