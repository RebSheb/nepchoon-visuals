#!/bin/bash
set -e  # Exit on error

# Clean up any existing files
rm -rf lambda/package lambda/lambda.zip

# Create package directory
cd lambda
mkdir -p package

# Install dependencies into package directory
pip install --target ./package \
    gremlinpython==3.7.1 \
    aiohttp==3.9.1 \
    aiohttp-retry==2.8.3 \
    async-timeout==4.0.3 \
    yarl==1.9.4 \
    multidict \
    frozenlist==1.4.1 \
    attrs==23.2.0 \
    boto3

# Create the directory structure in the package
mkdir -p package/event_handlers
mkdir -p package/utils

# Copy the Python files
cp index.py package/
cp event_handlers/*.py package/event_handlers/
cp utils/*.py package/utils/

# Create __init__.py files if they don't exist
touch package/event_handlers/__init__.py
touch package/utils/__init__.py

# Create zip file
cd package
zip -r ../lambda.zip .

# Clean up
cd ..
rm -rf package

echo "Lambda package created successfully" 