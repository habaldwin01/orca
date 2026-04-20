#!/bin/bash
SCRIPT_DIR=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )
cd $SCRIPT_DIR
./build-all.sh && docker run -p 8080:8080 --volume ./example-config.json:/opt/orca/config.json habaldwin01/orca:latest
