#!/usr/bin/env bash
# stop.sh — Stop all VPN processes
for pid_file in /tmp/zt-controller.pid /tmp/zt-api.pid /tmp/zt-node-*.pid; do
    if [ -f "$pid_file" ]; then
        PID=$(cat "$pid_file")
        kill "$PID" 2>/dev/null && echo "Stopped PID $PID"
        rm -f "$pid_file"
    fi
done
echo "All processes stopped."
