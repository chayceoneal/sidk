#!/bin/bash
# Double-click this file to create the Sidk report.
cd "$(dirname "$0")" || exit 1
python3 sidk.py
echo
read -n 1 -s -r -p "Press any key to close this window."
