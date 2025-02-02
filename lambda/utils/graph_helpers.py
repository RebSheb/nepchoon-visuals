import json

def add_resource_vertex(g, arn, resource_type, properties, event_time):
    """Add or update a resource vertex."""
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
    g.submit(resource_query, {}).all().result()

def add_resource_relationship(g, from_arn, to_arn, relationship_type):
    """Add a relationship between resources if it doesn't exist."""
    relationship_query = f"""
        g.V().has('Resource', 'arn', '{from_arn}')
        .as('from')
        .V().has('Resource', 'arn', '{to_arn}')
        .coalesce(
            inE('{relationship_type}').where(outV().as('from')),
            addE('{relationship_type}').from('from')
        )
    """
    g.submit(relationship_query, {}).all().result() 