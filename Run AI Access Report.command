#!/bin/bash
# Double-click this file to create the AI Access Report.
cd "$(dirname "$0")" || exit 1
python3 ai_access_report.py
echo
read -n 1 -s -r -p "Press any key to close this window."
