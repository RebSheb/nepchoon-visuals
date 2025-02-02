import boto3
from botocore.exceptions import ClientError
import json

def sync_resources(g):
    """Sync AWS resources to Neptune."""
    cloudcontrol = boto3.client('cloudcontrol')
    
    # Example resource types to track
    resource_types = [
        'AWS::S3::Bucket',
        'AWS::EC2::Instance',
        'AWS::IAM::Role',
        # Add more resource types...
    ]
    
    for resource_type in resource_types:
        try:
            paginator = cloudcontrol.get_paginator('list_resources')
            for page in paginator.paginate(TypeName=resource_type):
                for resource in page['ResourceDescriptions']:
                    resource_arn = resource['Identifier']
                    properties = resource.get('Properties', {})
                    
                    resource_query = f"""
                        g.V().hasLabel('Resource').has('arn', '{resource_arn}')
                        .fold()
                        .coalesce(
                            unfold(),
                            addV('Resource')
                                .property('arn', '{resource_arn}')
                                .property('type', '{resource_type}')
                                .property('properties', '{json.dumps(properties)}')
                        )
                    """
                    submit_query(g, resource_query, {})
                    
        except ClientError as e:
            logger.error(f"Error syncing {resource_type}: {str(e)}") 