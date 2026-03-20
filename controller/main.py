"""
controller/main.py
Controller entry-point: starts the auth TCP server + HTTP policy/log API.

Run:
    python -m controller.main --port 9001 --http-port 9002
"""

import argparse
import logging
import sys
import threading
import time
from pathlib import Path

from flask import Flask, jsonify, request
from flask_cors import CORS

# Adjust import path so we can run from project root
sys.path.insert(0, str(Path(__file__).parent.parent))

from controller.auth import AuthServer
from controller.policy import PolicyEngine

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("controller.main")


def create_http_app(policy: PolicyEngine, auth_server: AuthServer) -> Flask:
    """
    Build the Flask application that exposes the policy/log REST API.

    same JSON response shapes so the existing React frontend works unchanged.
    """
    app = Flask(__name__)
    CORS(app)  

    @app.route("/api/system-logs", methods=["GET", "OPTIONS"])
    def system_logs():
        logs = [sl.to_dict() for sl in auth_server.get_system_logs()]
        return jsonify({"logs": logs})

    @app.route("/api/policies", methods=["GET", "OPTIONS"])
    def get_policies():
        policies = policy.get_policies()
        rules = [
            {"from": from_svc, "to": to_svc, "allowed": allowed}
            for from_svc, destinations in policies.items()
            for to_svc, allowed in destinations.items()
        ]
        return jsonify({"policies": rules})

    @app.route("/api/policies/add", methods=["POST", "OPTIONS"])
    def add_policy():
        if request.method == "OPTIONS":
            return "", 204
        data = request.get_json(force=True)
        policy.add_policy(data["from"], data["to"], data["allowed"])
        policy.print_policy()
        return jsonify({"success": True})

    @app.route("/api/policies/remove", methods=["POST", "OPTIONS"])
    def remove_policy():
        if request.method == "OPTIONS":
            return "", 204
        data = request.get_json(force=True)
        policy.remove_policy(data["from"], data["to"])
        policy.print_policy()
        return jsonify({"success": True})

    return app


def _monitoring_loop(auth_server: AuthServer) -> None:
    """
    Periodically print active nodes.
    Python daemon thread so it stops when the process exits.
    """
    while True:
        time.sleep(5)
        nodes = auth_server.list_nodes()
        if nodes:
            now_str = time.strftime("%H:%M:%S")
            print(f"\n[{now_str}] Active Nodes:")
            for node_id, cert in nodes.items():
                delta = (cert.expires_at - __import__("datetime").datetime.now()).total_seconds()
                status = "✓ valid" if delta > 0 else "✗ expired"
                print(f"  {node_id[:8]} {cert.service_name} ({status}) - expires in {int(delta)}s")


def main() -> None:
    parser = argparse.ArgumentParser(description="Zero-Trust VPN Controller")
    parser.add_argument("--port", type=int, default=9001, help="Auth TCP port")
    parser.add_argument("--http-port", type=int, default=9002, help="HTTP API port")
    args = parser.parse_args()

    # Build auth server first (policy reference added after)
    auth_server = AuthServer(port=args.port, policy=None)

    # Build policy engine (back-references auth_server for system logging)
    policy = PolicyEngine(auth_server=auth_server)
    policy.print_policy()

    # Wire policy into auth server
    auth_server.policy = policy

    # ── Start auth TCP server in a daemon thread ──────────────────────
    auth_thread = threading.Thread(target=auth_server.start, daemon=True, name="auth-server")
    auth_thread.start()

    # ── Start monitoring thread ───────────────────────────────────────
    mon_thread = threading.Thread(target=_monitoring_loop, args=(auth_server,),
                                  daemon=True, name="monitor")
    mon_thread.start()

    time.sleep(0.3)   # let server socket bind before printing banner

    print("\n╔═════════════════════════════════════════════════╗")
    print("║        ZERO-TRUST VPN CONTROLLER (v1.0)         ║")
    print("╚═════════════════════════════════════════════════╝\n")
    print(f"📍 Controller listening on localhost:{args.port}")
    print(f"🔑 Controller Public Key: {auth_server.public_key_bytes.hex()[:32]}...")
    print()
    print("🔐 Authentication Protocol:")
    print("   1. Node sends certificate request with public key")
    print("   2. Controller sends random challenge (nonce)")
    print("   3. Node signs challenge with private key")
    print("   4. Controller verifies signature and issues certificate")
    print("   5. Certificate valid for 2 minutes")
    print()

    # ── Start HTTP API (Flask) ────────────────────────────────────────
    app = create_http_app(policy, auth_server)
    log.info(f"[HTTP] Policy API listening on port {args.http_port}")

    # Flask's dev server runs in the main thread.
    # For production use Gunicorn/uvicorn instead.
    app.run(host="0.0.0.0", port=args.http_port, use_reloader=False)


if __name__ == "__main__":
    main()
