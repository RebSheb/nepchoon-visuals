from . import ec2, rds

EVENT_HANDLERS = {
    # EC2 Events
    'RunInstances': ec2.handle_run_instances,
    'AttachVolume': ec2.handle_attach_volume,
    'CreateSecurityGroup': ec2.handle_create_security_group,
    
    # RDS Events
    'CreateDBInstance': rds.handle_create_db_instance,
} 