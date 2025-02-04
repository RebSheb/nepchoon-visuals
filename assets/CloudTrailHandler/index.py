import json
import boto3
import os
import gzip
from gremlin_python.driver import client
from gremlin_python.driver.aiohttp.transport import AiohttpTransport
import logging
from io import BytesIO
import re
from event_handlers import EVENT_HANDLERS
from utils.graph_helpers import sanitize_value

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Pattern for valid CloudTrail logs (excluding digest files)
CLOUDTRAIL_PATH_PATTERN = r"^AWSLogs/\d+/CloudTrail/[^/]+/\d{4}/\d{2}/\d{2}/"


def is_valid_cloudtrail_log(key: str) -> bool:
    """Check if the S3 key is a valid CloudTrail log file."""
    return bool(
        re.match(CLOUDTRAIL_PATH_PATTERN, key) and not "/CloudTrail-Digest/" in key
    )


def get_gremlin_client():
    """Create and return a Gremlin client."""
    neptune_endpoint = os.environ["NEPTUNE_ENDPOINT"]
    neptune_port = os.environ["NEPTUNE_PORT"]

    return client.Client(f"wss://{neptune_endpoint}:{neptune_port}/gremlin", "g")


def submit_query(g, query, bindings):
    """Submit a query and wait for the result."""
    logger.info(f"Executing query: {query}")
    logger.info(f"With bindings: {bindings}")
    return g.submit(query, bindings).all().result()


def clean_role_arn(arn: str) -> str:
    """Remove role session name from assumed role ARNs."""
    if ":assumed-role/" in arn:
        # Split the ARN and remove the session name (last part after the last slash)
        base_arn = arn.rsplit("/", 1)[0]
        return base_arn
    return arn


def process_cloudtrail_event(g, cloudtrail_event):
    """Process a single CloudTrail event."""
    event_name = cloudtrail_event.get("eventName", "")

    # Process user and action first
    user_identity = cloudtrail_event.get("userIdentity", {})
    event_time = cloudtrail_event.get("eventTime", "")
    event_source = cloudtrail_event.get("eventSource", "")
    aws_region = cloudtrail_event.get("awsRegion", "")
    account_id = cloudtrail_event.get("recipientAccountId", "")
    request_params = json.dumps(cloudtrail_event.get("requestParameters", {}))
    response_elements = json.dumps(cloudtrail_event.get("responseElements", {}))
    error_code = cloudtrail_event.get("errorCode", "")
    error_message = cloudtrail_event.get("errorMessage", "")
    source_ip = cloudtrail_event.get("sourceIPAddress", "")
    user_agent = cloudtrail_event.get("userAgent", "")

    user_arn = clean_role_arn(user_identity.get("arn", ""))
    user_type = user_identity.get("type", "")

    # Determine username based on identity type
    user_name = ""
    if user_type == "AssumedRole":
        # For assumed roles, extract just the role name without session
        role_name = (
            user_identity.get("sessionContext", {})
            .get("sessionIssuer", {})
            .get("userName", "")
        )
        if not role_name:
            # Extract role name from ARN without the session name
            role_name = user_arn.split("/")[-1] if user_arn else "Unknown"
        user_name = f"Role-{role_name}"
    elif user_type == "IAMUser":
        user_name = user_identity.get("userName", "")
    elif user_type == "Root":
        user_name = "AWS-Root"
    else:
        # Handle other identity types (e.g., Service, Federation)
        user_name = user_identity.get(
            "userName", user_identity.get("principalId", "Unknown")
        )

    if not user_arn:
        return

    # Add or get user vertex
    user_query = f"""
        g.V().hasLabel('User').has('arn', '{user_arn}')
        .fold()
        .coalesce(
            unfold(),
            addV('User')
                .property('arn', '{user_arn}')
                .property('type', '{user_type}')
                .property('userName', '{user_name}')
        )
    """
    submit_query(g, user_query, {})

    # Enhanced Action vertex creation
    action_query = f"""
        g.addV('Action')
            .property('name', '{sanitize_value(event_name)}')
            .property('timestamp', '{sanitize_value(event_time)}')
            .property('source', '{sanitize_value(event_source)}')
            .property('region', '{sanitize_value(aws_region)}')
            .property('requestParameters', '{sanitize_value(request_params)}')
            .property('responseElements', '{sanitize_value(response_elements)}')
            .property('errorCode', '{sanitize_value(error_code)}')
            .property('errorMessage', '{sanitize_value(error_message)}')
            .property('sourceIP', '{sanitize_value(source_ip)}')
            .property('userAgent', '{sanitize_value(user_agent)}')
    """
    submit_query(g, action_query, {})

    # Create edge
    edge_query = f"""
        g.V().has('User', 'arn', '{user_arn}')
            .as('u')
            .V().has('Action', 'timestamp', '{event_time}')
            .addE('PERFORMED')
            .from('u')
            .property('timestamp', '{event_time}')
    """
    submit_query(g, edge_query, {})

    # Enhanced resource processing
    def add_resource_vertex(arn, resource_type, properties=None):
        resource_query = f"""
            g.V().hasLabel('Resource').has('arn', '{arn}')
            .fold()
            .coalesce(
                unfold(),
                addV('Resource')
                    .property('arn', '{arn}')
                    .property('type', '{resource_type}')
                    .property('properties', '{json.dumps(properties or {})}')
                    .property('lastUpdated', '{event_time}')
            )
        """
        submit_query(g, resource_query, {})
        return arn

    def add_resource_relationship(from_arn, to_arn, relationship_type):
        relationship_query = f"""
            g.V().has('Resource', 'arn', '{from_arn}')
            .as('from')
            .V().has('Resource', 'arn', '{to_arn}')
            .coalesce(
                inE('{relationship_type}').where(outV().as('from')),
                addE('{relationship_type}').from('from')
            )
        """
        submit_query(g, relationship_query, {})

    # Handle specific event types
    if event_name in EVENT_HANDLERS:
        try:
            EVENT_HANDLERS[event_name](g, cloudtrail_event, aws_region, account_id)
        except Exception as e:
            logger.error(f"Error processing event {event_name}: {str(e)}")


def handler(event, context):
    g = None
    try:
        g = get_gremlin_client()

        logger.info("Received event:")
        logger.info(json.dumps(event, indent=2))

        for record in event["Records"]:
            logger.info("Processing record:")
            logger.info(json.dumps(record, indent=2))

            # Parse SQS message to get S3 event
            body = json.loads(record["body"])
            logger.info("Parsed SQS message body:")
            logger.info(json.dumps(body, indent=2))

            # Check if this is an SNS message or direct S3 event
            if "Message" in body:
                # SNS wrapped message
                s3_record = json.loads(body["Message"])["Records"][0]
            else:
                # Direct S3 event in SQS
                s3_record = body["Records"][0]

            logger.info("Extracted S3 record:")
            logger.info(json.dumps(s3_record, indent=2))

            bucket = s3_record["s3"]["bucket"]["name"]
            key = s3_record["s3"]["object"]["key"]

            logger.info(f"Processing S3 object: s3://{bucket}/{key}")

            # Skip if not a valid CloudTrail log
            if not is_valid_cloudtrail_log(key):
                logger.info(f"Skipping non-CloudTrail log file: {key}")
                continue

            # Get the CloudTrail log file
            s3 = boto3.client("s3")
            response = s3.get_object(Bucket=bucket, Key=key)
            logger.info(f"Successfully retrieved file from S3: s3://{bucket}/{key}")

            # Decompress gzip and parse JSON
            with gzip.GzipFile(fileobj=BytesIO(response["Body"].read())) as gzipfile:
                log_data = json.load(gzipfile)
                logger.info(
                    f"Successfully decompressed and parsed log file containing {len(log_data.get('Records', []))} events"
                )

            # Process each event
            for cloudtrail_event in log_data.get("Records", []):
                process_cloudtrail_event(g, cloudtrail_event)

    except Exception as e:
        logger.error(f"Error processing events: {str(e)}", exc_info=True)
        raise e
    finally:
        if g:
            g.close()

    return {"statusCode": 200, "body": "Successfully processed CloudTrail logs"}
