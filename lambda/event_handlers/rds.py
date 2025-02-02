import json
from ..utils.graph_helpers import add_resource_vertex, add_resource_relationship

def handle_create_db_instance(g, event, region, account_id):
    """Handle RDS CreateDBInstance event."""
    params = event.get('requestParameters', {})
    response = event.get('responseElements', {})
    event_time = event.get('eventTime', '')
    
    db_instance_id = params.get('dBInstanceIdentifier')
    if db_instance_id:
        db_arn = f"arn:aws:rds:{region}:{account_id}:db:{db_instance_id}"
        add_resource_vertex(g, db_arn, 'AWS::RDS::DBInstance', response, event_time)
        
        # Process VPC Security Groups
        for sg in params.get('vpcSecurityGroupIds', []):
            sg_arn = f"arn:aws:ec2:{region}:{account_id}:security-group/{sg}"
            add_resource_relationship(g, db_arn, sg_arn, 'USES_SECURITY_GROUP') 