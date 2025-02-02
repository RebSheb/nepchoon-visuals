import json
import boto3
import os
import gzip
from gremlin_python.driver import client
from gremlin_python.driver.aiohttp.transport import AiohttpTransport
import logging
from io import BytesIO
import re

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Pattern for valid CloudTrail logs (excluding digest files)
CLOUDTRAIL_PATH_PATTERN = r'^AWSLogs/\d+/CloudTrail/[^/]+/\d{4}/\d{2}/\d{2}/'

def is_valid_cloudtrail_log(key: str) -> bool:
    """Check if the S3 key is a valid CloudTrail log file."""
    return bool(
        re.match(CLOUDTRAIL_PATH_PATTERN, key) 
        and not '/CloudTrail-Digest/' in key
    )

def get_gremlin_client():
    """Create and return a Gremlin client."""
    neptune_endpoint = os.environ['NEPTUNE_ENDPOINT']
    neptune_port = os.environ['NEPTUNE_PORT']
    
    return client.Client(
        f'wss://{neptune_endpoint}:{neptune_port}/gremlin',
        'g'
    )

def submit_query(g, query, bindings):
    """Submit a query and wait for the result."""
    return g.submit(query, bindings).all().result()

def process_cloudtrail_event(g, cloudtrail_event):
    """Process a single CloudTrail event."""
    user_identity = cloudtrail_event.get('userIdentity', {})
    event_name = cloudtrail_event.get('eventName', '')
    event_time = cloudtrail_event.get('eventTime', '')
    event_source = cloudtrail_event.get('eventSource', '')
    aws_region = cloudtrail_event.get('awsRegion', '')
    request_params = json.dumps(cloudtrail_event.get('requestParameters', {}))
    response_elements = json.dumps(cloudtrail_event.get('responseElements', {}))
    error_code = cloudtrail_event.get('errorCode', '')
    error_message = cloudtrail_event.get('errorMessage', '')
    source_ip = cloudtrail_event.get('sourceIPAddress', '')
    user_agent = cloudtrail_event.get('userAgent', '')
    
    user_arn = user_identity.get('arn', '')
    user_type = user_identity.get('type', '')
    
    # Determine username based on identity type
    user_name = ''
    if user_type == 'AssumedRole':
        # For assumed roles, use RoleSessionName or extract from ARN
        user_name = user_identity.get('sessionContext', {}).get('sessionIssuer', {}).get('userName', '')
        if not user_name:
            # Extract role name from ARN if userName not available
            role_session_name = user_identity.get('sessionContext', {}).get('sessionIssuer', {}).get('arn', '').split('/')[-1]
            user_name = f"Role-{role_session_name}"
    elif user_type == 'IAMUser':
        user_name = user_identity.get('userName', '')
    elif user_type == 'Root':
        user_name = 'AWS-Root'
    else:
        # Handle other identity types (e.g., Service, Federation)
        user_name = user_identity.get('userName', user_identity.get('principalId', 'Unknown'))
    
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
            .property('name', '{event_name}')
            .property('timestamp', '{event_time}')
            .property('source', '{event_source}')
            .property('region', '{aws_region}')
            .property('requestParameters', '{request_params}')
            .property('responseElements', '{response_elements}')
            .property('errorCode', '{error_code}')
            .property('errorMessage', '{error_message}')
            .property('sourceIP', '{source_ip}')
            .property('userAgent', '{user_agent}')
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

    # Process EC2 instance relationships
    if event_name == 'RunInstances':
        response = cloudtrail_event.get('responseElements', {})
        instances = response.get('instancesSet', {}).get('items', [])
        
        for instance in instances:
            instance_id = instance.get('instanceId')
            if instance_id:
                instance_arn = f"arn:aws:ec2:{aws_region}:{account_id}:instance/{instance_id}"
                add_resource_vertex(instance_arn, 'AWS::EC2::Instance', instance)

                # Process Security Groups
                for sg in instance.get('groupSet', {}).get('items', []):
                    sg_id = sg.get('groupId')
                    if sg_id:
                        sg_arn = f"arn:aws:ec2:{aws_region}:{account_id}:security-group/{sg_id}"
                        add_resource_vertex(sg_arn, 'AWS::EC2::SecurityGroup', sg)
                        add_resource_relationship(instance_arn, sg_arn, 'USES_SECURITY_GROUP')

                # Process Network Interfaces
                for eni in instance.get('networkInterfaceSet', {}).get('items', []):
                    eni_id = eni.get('networkInterfaceId')
                    if eni_id:
                        eni_arn = f"arn:aws:ec2:{aws_region}:{account_id}:network-interface/{eni_id}"
                        add_resource_vertex(eni_arn, 'AWS::EC2::NetworkInterface', eni)
                        add_resource_relationship(instance_arn, eni_arn, 'HAS_NETWORK_INTERFACE')

                # Process EBS Volumes
                for volume in instance.get('blockDeviceMapping', []):
                    volume_id = volume.get('ebs', {}).get('volumeId')
                    if volume_id:
                        volume_arn = f"arn:aws:ec2:{aws_region}:{account_id}:volume/{volume_id}"
                        add_resource_vertex(volume_arn, 'AWS::EC2::Volume', volume)
                        add_resource_relationship(instance_arn, volume_arn, 'HAS_VOLUME')

    # Process other resource relationships based on event type
    elif event_name == 'AttachVolume':
        params = cloudtrail_event.get('requestParameters', {})
        volume_id = params.get('volumeId')
        instance_id = params.get('instanceId')
        if volume_id and instance_id:
            volume_arn = f"arn:aws:ec2:{aws_region}:{account_id}:volume/{volume_id}"
            instance_arn = f"arn:aws:ec2:{aws_region}:{account_id}:instance/{instance_id}"
            add_resource_relationship(instance_arn, volume_arn, 'HAS_VOLUME')

def handler(event, context):
    g = None
    try:
        g = get_gremlin_client()
        
        for record in event['Records']:
            bucket = record['s3']['bucket']['name']
            key = record['s3']['object']['key']
            
            # Get the CloudTrail log file
            s3 = boto3.client('s3')
            response = s3.get_object(Bucket=bucket, Key=key)
            logger.info(f"Processing file: s3://{bucket}/{key}")
            
            # Decompress gzip and parse JSON
            with gzip.GzipFile(fileobj=BytesIO(response['Body'].read())) as gzipfile:
                log_data = json.load(gzipfile)
            
            # Process each event
            for cloudtrail_event in log_data.get('Records', []):
                process_cloudtrail_event(g, cloudtrail_event)
                
    except Exception as e:
        logger.error(f"Error processing events: {str(e)}")
        raise e
    finally:
        if g:
            g.close()
    
    return {
        'statusCode': 200,
        'body': 'Successfully processed CloudTrail logs'
    } 