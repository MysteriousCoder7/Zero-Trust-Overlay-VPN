#!/usr/bin/env bash
# start.sh — Start the controller + API server
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

echo "Starting Zero-Trust VPN (Python)..."
echo ""

# Check Python
if ! command -v python3 &>/dev/null; then
    echo "Error: python3 not found"
    exit 1
fi

# Install dependencies if needed
if ! python3 -c "import cryptography" 2>/dev/null; then
    echo "Installing dependencies..."
    pip3 install -r requirements.txt
fi

echo "Starting controller on port 9001 (TCP) + 9002 (HTTP)..."
python3 -m controller.main --port 9001 --http-port 9002 &
CONTROLLER_PID=$!
echo "Controller PID: $CONTROLLER_PID"
echo $CONTROLLER_PID > /tmp/zt-controller.pid

sleep 1

echo "Starting API server on port 8080..."
python3 -m api.main &
API_PID=$!
echo "API PID: $API_PID"
echo $API_PID > /tmp/zt-api.pid

echo ""
echo "✓ System started!"
echo "  Controller:  localhost:9001 (TCP auth) / localhost:9002 (HTTP API)"
echo "  Web UI:      http://localhost:8080"
echo ""
echo "Press Ctrl+C to stop, or run ./stop.sh"
wait
