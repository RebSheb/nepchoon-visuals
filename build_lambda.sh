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

# Create zip file
cd package
zip -r ../lambda.zip .
cd ..
zip -g lambda.zip index.py

# Clean up
rm -rf package

echo "Lambda package created successfully" 