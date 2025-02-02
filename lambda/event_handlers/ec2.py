import json
from ..utils.graph_helpers import add_resource_vertex, add_resource_relationship

def handle_run_instances(g, event, region, account_id):
    """Handle EC2 RunInstances event."""
    response = event.get('responseElements', {})
    instances = response.get('instancesSet', {}).get('items', [])
    event_time = event.get('eventTime', '')
    
    for instance in instances:
        instance_id = instance.get('instanceId')
        if instance_id:
            instance_arn = f"arn:aws:ec2:{region}:{account_id}:instance/{instance_id}"
            add_resource_vertex(g, instance_arn, 'AWS::EC2::Instance', instance, event_time)

            # Process Security Groups
            for sg in instance.get('groupSet', {}).get('items', []):
                sg_id = sg.get('groupId')
                if sg_id:
                    sg_arn = f"arn:aws:ec2:{region}:{account_id}:security-group/{sg_id}"
                    add_resource_vertex(g, sg_arn, 'AWS::EC2::SecurityGroup', sg, event_time)
                    add_resource_relationship(g, instance_arn, sg_arn, 'USES_SECURITY_GROUP')

            # Process Network Interfaces
            for eni in instance.get('networkInterfaceSet', {}).get('items', []):
                eni_id = eni.get('networkInterfaceId')
                if eni_id:
                    eni_arn = f"arn:aws:ec2:{region}:{account_id}:network-interface/{eni_id}"
                    add_resource_vertex(g, eni_arn, 'AWS::EC2::NetworkInterface', eni, event_time)
                    add_resource_relationship(g, instance_arn, eni_arn, 'HAS_NETWORK_INTERFACE')

            # Process EBS Volumes
            for volume in instance.get('blockDeviceMapping', []):
                volume_id = volume.get('ebs', {}).get('volumeId')
                if volume_id:
                    volume_arn = f"arn:aws:ec2:{region}:{account_id}:volume/{volume_id}"
                    add_resource_vertex(g, volume_arn, 'AWS::EC2::Volume', volume, event_time)
                    add_resource_relationship(g, instance_arn, volume_arn, 'HAS_VOLUME')

def handle_attach_volume(g, event, region, account_id):
    """Handle EC2 AttachVolume event."""
    params = event.get('requestParameters', {})
    volume_id = params.get('volumeId')
    instance_id = params.get('instanceId')
    
    if volume_id and instance_id:
        volume_arn = f"arn:aws:ec2:{region}:{account_id}:volume/{volume_id}"
        instance_arn = f"arn:aws:ec2:{region}:{account_id}:instance/{instance_id}"
        add_resource_relationship(g, instance_arn, volume_arn, 'HAS_VOLUME') 