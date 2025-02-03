import json
from utils.graph_helpers import add_resource_vertex, add_resource_relationship


def handle_run_instances(g, event, region, account_id):
    """Handle EC2 RunInstances event."""
    response = event.get("responseElements", {})
    instances = response.get("instancesSet", {}).get("items", [])
    event_time = event.get("eventTime", "")

    # Get the user who performed the action
    user_identity = event.get("userIdentity", {})
    user_arn = user_identity.get("arn", "")

    for instance in instances:
        instance_id = instance.get("instanceId")
        if instance_id:
            instance_arn = f"arn:aws:ec2:{region}:{account_id}:instance/{instance_id}"
            add_resource_vertex(
                g, instance_arn, "AWS::EC2::Instance", instance, event_time
            )

            # Create CREATED relationship from user to instance
            created_query = f"""
                g.V().has('User', 'arn', '{user_arn}')
                .as('u')
                .V().has('Resource', 'arn', '{instance_arn}')
                .coalesce(
                    inE('CREATED').where(outV().as('u')),
                    addE('CREATED').from('u').property('timestamp', '{event_time}')
                )
            """
            g.submit(created_query, {}).all().result()

            # Only track security group usage relationship
            for sg in instance.get("groupSet", {}).get("items", []):
                sg_id = sg.get("groupId")
                if sg_id:
                    sg_arn = f"arn:aws:ec2:{region}:{account_id}:security-group/{sg_id}"
                    add_resource_relationship(
                        g, instance_arn, sg_arn, "USES_SECURITY_GROUP"
                    )

            # Process Network Interfaces
            for eni in instance.get("networkInterfaceSet", {}).get("items", []):
                eni_id = eni.get("networkInterfaceId")
                if eni_id:
                    eni_arn = (
                        f"arn:aws:ec2:{region}:{account_id}:network-interface/{eni_id}"
                    )
                    add_resource_vertex(
                        g, eni_arn, "AWS::EC2::NetworkInterface", eni, event_time
                    )
                    add_resource_relationship(
                        g, instance_arn, eni_arn, "HAS_NETWORK_INTERFACE"
                    )

                    # Create CREATED relationship from user to ENI
                    created_query = f"""
                        g.V().has('User', 'arn', '{user_arn}')
                        .as('u')
                        .V().has('Resource', 'arn', '{eni_arn}')
                        .coalesce(
                            inE('CREATED').where(outV().as('u')),
                            addE('CREATED').from('u').property('timestamp', '{event_time}')
                        )
                    """
                    g.submit(created_query, {}).all().result()

            # Process EBS Volumes
            for volume in instance.get("blockDeviceMapping", []):
                volume_id = volume.get("ebs", {}).get("volumeId")
                if volume_id:
                    volume_arn = f"arn:aws:ec2:{region}:{account_id}:volume/{volume_id}"
                    add_resource_vertex(
                        g, volume_arn, "AWS::EC2::Volume", volume, event_time
                    )
                    add_resource_relationship(g, instance_arn, volume_arn, "HAS_VOLUME")

                    # Create CREATED relationship from user to volume
                    created_query = f"""
                        g.V().has('User', 'arn', '{user_arn}')
                        .as('u')
                        .V().has('Resource', 'arn', '{volume_arn}')
                        .coalesce(
                            inE('CREATED').where(outV().as('u')),
                            addE('CREATED').from('u').property('timestamp', '{event_time}')
                        )
                    """
                    g.submit(created_query, {}).all().result()


def handle_attach_volume(g, event, region, account_id):
    """Handle EC2 AttachVolume event."""
    params = event.get("requestParameters", {})
    volume_id = params.get("volumeId")
    instance_id = params.get("instanceId")

    if volume_id and instance_id:
        volume_arn = f"arn:aws:ec2:{region}:{account_id}:volume/{volume_id}"
        instance_arn = f"arn:aws:ec2:{region}:{account_id}:instance/{instance_id}"
        add_resource_relationship(g, instance_arn, volume_arn, "HAS_VOLUME")


def handle_detach_volume(g, event, region, account_id):
    """Handle EC2 DetachVolume event."""
    params = event.get("requestParameters", {})
    volume_id = params.get("volumeId")
    instance_id = params.get("instanceId")

    if volume_id and instance_id:
        volume_arn = f"arn:aws:ec2:{region}:{account_id}:volume/{volume_id}"
        instance_arn = f"arn:aws:ec2:{region}:{account_id}:instance/{instance_id}"
        delete_resource_relationship(g, instance_arn, volume_arn, "HAS_VOLUME")


def delete_resource_relationship(g, from_arn, to_arn, relationship_type):
    """Delete a relationship between two resources."""
    query = f"""
        g.V().has('Resource', 'arn', '{from_arn}')
        .outE('{relationship_type}')
        .where(inV().has('Resource', 'arn', '{to_arn}'))
        .drop()
    """
    g.submit(query, {}).all().result()


def handle_create_security_group(g, event, region, account_id):
    """Handle EC2 CreateSecurityGroup event."""
    params = event.get("requestParameters", {})
    response = event.get("responseElements", {})
    event_time = event.get("eventTime", "")
    user_identity = event.get("userIdentity", {})
    user_arn = user_identity.get("arn", "")

    sg_id = response.get("groupId")
    if sg_id:
        sg_arn = f"arn:aws:ec2:{region}:{account_id}:security-group/{sg_id}"
        add_resource_vertex(
            g,
            sg_arn,
            "AWS::EC2::SecurityGroup",
            {
                "groupName": params.get("groupName"),
                "description": params.get("groupDescription"),
                "vpcId": params.get("vpcId"),
            },
            event_time,
        )

        # Create CREATED relationship from user to security group
        created_query = f"""
            g.V().has('User', 'arn', '{user_arn}')
            .as('u')
            .V().has('Resource', 'arn', '{sg_arn}')
            .coalesce(
                inE('CREATED').where(outV().as('u')),
                addE('CREATED').from('u').property('timestamp', '{event_time}')
            )
        """
        g.submit(created_query, {}).all().result()


def handle_delete_network_interface(g, event, region, account_id):
    """Handle EC2 DeleteNetworkInterface event."""
    params = event.get("requestParameters", {})
    eni_id = params.get("networkInterfaceId")

    if eni_id:
        eni_arn = f"arn:aws:ec2:{region}:{account_id}:network-interface/{eni_id}"

        # First delete any relationships where this ENI is the target
        query = f"""
            g.V().has('Resource', 'arn', '{eni_arn}')
            .bothE()
            .drop()
        """
        g.submit(query, {}).all().result()

        # Then delete the ENI vertex itself
        query = f"""
            g.V().has('Resource', 'arn', '{eni_arn}')
            .drop()
        """
        g.submit(query, {}).all().result()


def handle_delete_security_group(g, event, region, account_id):
    """Handle EC2 DeleteSecurityGroup event."""
    params = event.get("requestParameters", {})
    sg_id = params.get("groupId")

    if sg_id:
        sg_arn = f"arn:aws:ec2:{region}:{account_id}:security-group/{sg_id}"

        # First delete all relationships involving this security group
        query = f"""
            g.V().has('Resource', 'arn', '{sg_arn}')
            .bothE()
            .drop()
        """
        g.submit(query, {}).all().result()

        # Then delete the security group vertex itself
        query = f"""
            g.V().has('Resource', 'arn', '{sg_arn}')
            .drop()
        """
        g.submit(query, {}).all().result()
