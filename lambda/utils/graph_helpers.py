import json
import logging
import re

logger = logging.getLogger()

def escape_string(s):
    """Escape special characters in strings for Gremlin queries."""
    if not isinstance(s, str):
        return s
    # Replace single quotes with escaped single quotes
    s = s.replace("'", "\\'")
    # Replace newlines with spaces
    s = s.replace("\n", " ")
    # Replace carriage returns
    s = s.replace("\r", " ")
    return s

def sanitize_value(value):
    """Sanitize a value for use in a Gremlin query."""
    if isinstance(value, dict) or isinstance(value, list):
        return escape_string(json.dumps(value))
    return escape_string(str(value))

def add_resource_vertex(g, arn, resource_type, properties, event_time):
    """Add or update a resource vertex."""
    resource_query = f"""
        g.V().hasLabel('Resource').has('arn', '{sanitize_value(arn)}')
        .fold()
        .coalesce(
            unfold(),
            addV('Resource')
                .property('arn', '{sanitize_value(arn)}')
                .property('type', '{sanitize_value(resource_type)}')
                .property('properties', '{sanitize_value(json.dumps(properties or {}))}')
                .property('lastUpdated', '{sanitize_value(event_time)}')
        )
    """
    logger.info(f"Executing resource vertex query: {resource_query}")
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
    logger.info(f"Executing relationship query: {relationship_query}")
    g.submit(relationship_query, {}).all().result() 