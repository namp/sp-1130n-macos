#!/bin/bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo: sudo packaging/uninstall.sh" >&2
  exit 1
fi

launchctl bootout system/com.sp1130n.escl >/dev/null 2>&1 || true
rm -f /Library/LaunchDaemons/com.sp1130n.escl.plist
rm -rf "/Library/Application Support/sp1130n-escl"
rm -f /var/log/sp1130n-escl.log
echo "SP-1130N bridge removed."
