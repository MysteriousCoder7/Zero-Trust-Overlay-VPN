#!/usr/bin/env bash
# run-node.sh — Start a node agent
# Usage: ./run-node.sh backend 5002 listen
#        ./run-node.sh frontend 5001 connect backend localhost:5002
SERVICE=${1:-backend}
PORT=${2:-5002}
ACTION=${3:-listen}
TARGET=${4:-}
TARGET_ADDR=${5:-}

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

ARGS="--service $SERVICE --port $PORT --action $ACTION"
if [ -n "$TARGET" ]; then ARGS="$ARGS --target $TARGET"; fi
if [ -n "$TARGET_ADDR" ]; then ARGS="$ARGS --target-addr $TARGET_ADDR"; fi

python3 -m node.main $ARGS &
NODE_PID=$!
echo $NODE_PID > /tmp/zt-node-${SERVICE}.pid
echo "Node $SERVICE started (PID $NODE_PID)"
wait $NODE_PID
