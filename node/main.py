"""
node/main.py
Node agent entry-point.

Run:
    # Listen mode (backend service)
    python -m node.main --service backend --port 5002 --action listen

    # Connect mode (frontend connecting to backend)
    python -m node.main --service frontend --port 5001 \
        --action connect --target backend --target-addr localhost:5002

    # Demo mode (just authenticate, then wait)
    python -m node.main --service backend --port 5002 --action demo
"""

import argparse
import logging
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from node.tunnel import Node

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("node.main")

VALID_SERVICES = {"frontend", "backend", "database", "bob", "alice"}
DEFAULT_PORTS = {"frontend": 5001, "backend": 5002, "database": 5003, "bob": 5004, "alice": 5005}


def monitor_certificate_expiry(node: Node) -> None:
    """
    Warn and re-authenticate when certificate is about to expire.
    Runs as a daemon thread.
    """
    while True:
        time.sleep(10)
        cert = node.get_certificate()
        if cert is None:
            continue

        remaining = (cert.expires_at - __import__("datetime").datetime.now()).total_seconds()
        if remaining <= 0:
            log.warning(f"[{node.service_name}] ⚠️  Certificate EXPIRED! Re-authenticating...")
            try:
                node.authenticate()
                log.info(f"[{node.service_name}] ✓ Re-authenticated successfully")
            except Exception as exc:
                log.error(f"[{node.service_name}] Re-authentication failed: {exc}")
        elif remaining < 30:
            log.warning(f"[{node.service_name}] ⚠️  Certificate expires in {remaining:.0f}s")


def main() -> None:
    parser = argparse.ArgumentParser(description="Zero-Trust VPN Node Agent")
    parser.add_argument("--service", default="frontend",
                        help="Service name (frontend, backend, database, …)")
    parser.add_argument("--port", type=int, default=0,
                        help="Listen port (default: based on service name)")
    parser.add_argument("--controller", default="localhost:9001",
                        help="Controller address (host:port)")
    parser.add_argument("--action", default="listen",
                        choices=["listen", "connect", "demo"],
                        help="Action: listen | connect | demo")
    parser.add_argument("--target", default="",
                        help="Target service name (for connect action)")
    parser.add_argument("--target-addr", default="",
                        help="Target address host:port (for connect action)")
    args = parser.parse_args()

    service_name = args.service
    if service_name not in VALID_SERVICES:
        log.error(f"Invalid service name: {service_name}")
        sys.exit(1)

    port = args.port if args.port != 0 else DEFAULT_PORTS.get(service_name, 6000)

    # ── Create & start node ───────────────────────────────────────────
    node = Node(service_name=service_name, controller_addr=args.controller, listen_port=port)

    node.start()   # begins listening in a background thread

    print("\n╔═════════════════════════════════════════════════╗")
    print("║      ZERO-TRUST VPN NODE AGENT (v1.0)          ║")
    print("╚═════════════════════════════════════════════════╝\n")
    print(f"🔧 Service:       {service_name}")
    print(f"📍 Listen Port:   {port}")
    print(f"🎯 Controller:    {args.controller}")
    print(f"🔑 Node ID:       {node.node_id[:8]}...\n")

    # ── Authenticate ──────────────────────────────────────────────────
    print("🔐 Authenticating with controller...")
    try:
        node.authenticate()
    except Exception as exc:
        log.error(f"Authentication failed: {exc}")
        sys.exit(1)

    cert = node.get_certificate()
    print(f"✓ Node authenticated successfully!")
    print(f"  Certificate expires: {cert.expires_at.strftime('%H:%M:%S')}\n")

    # ── Start certificate expiry monitor (daemon thread) ─────────────
    threading.Thread(target=monitor_certificate_expiry, args=(node,),
                     daemon=True, name="cert-monitor").start()

    # ── Action dispatch ───────────────────────────────────────────────
    if args.action == "listen":
        print("👂 Node listening for connections...")
        threading.Event().wait()   # block forever

    elif args.action == "connect":
        if not args.target or not args.target_addr:
            log.error("connect action requires --target and --target-addr")
            sys.exit(1)

        time.sleep(1)
        print(f"🔗 Connecting to {args.target} at {args.target_addr}...")
        try:
            conn, channel = node.connect_to_peer(args.target, args.target_addr)
            print("✓ Connected! Sending test message...")
            # Encrypt and send a test message
            msg = f"Hello from {service_name}".encode("utf-8")
            encrypted = channel.encrypt(msg)
            conn.sendall(encrypted)
            time.sleep(1)
            print("✓ Demo complete.")
            conn.close()
        except Exception as exc:
            log.error(f"Connection failed: {exc}")
            sys.exit(1)

    elif args.action == "demo":
        print("🎬 Running in demo mode")
        threading.Event().wait()


if __name__ == "__main__":
    main()
