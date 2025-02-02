from . import ec2, rds

EVENT_HANDLERS = {
    'RunInstances': ec2.handle_run_instances,
    'AttachVolume': ec2.handle_attach_volume,
    'CreateDBInstance': rds.handle_create_db_instance,
} 