#!/bin/bash
set -e  # Exit on error

# Clean up any existing files
rm -rf assets/CloudTrailHandler/package assets/CloudTrailHandler/lambda.zip
rm -rf assets/ConfigProcessor/package assets/ConfigProcessor/lambda.zip

# Create shared package directory for dependencies
mkdir -p shared_packages

# Install shared dependencies
pip install --target ./shared_packages \
    gremlinpython==3.7.1 \
    aiohttp==3.9.1 \
    aiohttp-retry==2.8.3 \
    async-timeout==4.0.3 \
    yarl==1.9.4 \
    multidict \
    frozenlist==1.4.1 \
    attrs==23.2.0 \
    boto3

# Process CloudTrailHandler Lambda
cd assets/CloudTrailHandler
mkdir -p package
cp -r ../../shared_packages/* package/

# Create the CloudTrailHandler directory structure
mkdir -p package/event_handlers
mkdir -p package/utils

# Copy the CloudTrailHandler Python files
cp index.py package/
cp event_handlers/*.py package/event_handlers/
cp utils/*.py package/utils/

# Create __init__.py files if they don't exist
touch package/event_handlers/__init__.py
touch package/utils/__init__.py

# Create CloudTrailHandler zip file
cd package
zip -r ../lambda.zip .
cd ..
rm -rf package

# Process ConfigProcessor Lambda
cd ../ConfigProcessor
mkdir -p package
cp -r ../../shared_packages/* package/

# Create the ConfigProcessor directory structure
mkdir -p package/utils

# Copy the ConfigProcessor Python files
cp config_processor.py package/
cp utils/*.py package/utils/

# Create __init__.py files if they don't exist
touch package/utils/__init__.py

# Create ConfigProcessor zip file
cd package
zip -r ../lambda.zip .
cd ..
rm -rf package

# Clean up shared packages
cd ../..
rm -rf shared_packages

echo "Lambda packages created successfully" 