"""
api/main.py
Web interface API server — bridges the React frontend to the controller
and node agents.


Run:
    python -m api.main
"""

import logging
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional
import requests

sys.path.insert(0, str(Path(__file__).parent.parent))

from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
from flask_socketio import SocketIO

from node.tunnel import Node

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("api")


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

class ServiceRecord:
    def __init__(self, name: str, port: int, node: Node) -> None:
        self.name = name
        self.port = port
        self.node = node
        self.node_id = node.node_id
        self.status = "running"
        self.created_at = datetime.now()

    def to_dict(self) -> dict:
        cert = self.node.get_certificate()
        return {
            "name": self.name,
            "port": self.port,
            "nodeId": self.node_id,
            "status": self.status,
            "certExpiry": cert.expires_at.isoformat() if cert else None,
            "createdAt": self.created_at.isoformat(),
        }


class MessageRecord:
    def __init__(self, id_: str, from_: str, to: str, content: str) -> None:
        self.id = id_
        self.from_ = from_
        self.to = to
        self.content = content
        self.sent_at = datetime.now()
        self.status = "sending"   # "sent" | "delivered" | "failed"
        self.error = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "from": self.from_,
            "to": self.to,
            "content": self.content,
            "sentAt": self.sent_at.isoformat(),
            "status": self.status,
            "error": self.error,
        }


class LogEntry:
    def __init__(self, level: str, service: str, event: str, details: str) -> None:
        self.timestamp = datetime.now()
        self.level = level
        self.service = service
        self.event = event
        self.details = details

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp.isoformat(),
            "level": self.level,
            "service": self.service,
            "event": self.event,
            "details": self.details,
        }


# ---------------------------------------------------------------------------
# API Server
# ---------------------------------------------------------------------------

class APIServer:
    def __init__(self, port: int, controller_addr: str, controller_http_addr: str) -> None:
        self.port = port
        self.controller_addr = controller_addr          # TCP: host:port
        self.controller_http_addr = controller_http_addr  # HTTP: host:port

        self._lock = threading.RLock()
        self._services: Dict[str, ServiceRecord] = {}
        self._messages: List[MessageRecord] = []
        self._logs: List[LogEntry] = []
        self._next_port = 6000

        self.app = Flask(__name__, static_folder=None)
        CORS(self.app)
        self.socketio = SocketIO(self.app, cors_allowed_origins="*",
                                 async_mode="threading")

        self._register_routes()

    # ------------------------------------------------------------------
    # Route registration
    # ------------------------------------------------------------------

    def _register_routes(self) -> None:
        app = self.app

        @app.route("/api/services", methods=["GET", "OPTIONS"])
        def get_services():
            with self._lock:
                svcs = [s.to_dict() for s in self._services.values()]
            return jsonify({"services": svcs})

        @app.route("/api/services/create", methods=["POST", "OPTIONS"])
        def create_service():
            if request.method == "OPTIONS":
                return "", 204
            data = request.get_json(force=True)
            name = data.get("name", "")
            return self._handle_create_service(name)

        @app.route("/api/services/delete", methods=["POST", "OPTIONS"])
        def delete_service():
            if request.method == "OPTIONS":
                return "", 204
            data = request.get_json(force=True)
            name = data.get("name", "")
            with self._lock:
                self._services.pop(name, None)
            self._add_log("info", name, "Service Deleted", "Service removed from system")
            return jsonify({"success": True})

        @app.route("/api/messages/send", methods=["POST", "OPTIONS"])
        def send_message():
            if request.method == "OPTIONS":
                return "", 204
            data = request.get_json(force=True)
            return self._handle_send_message(
                data.get("from", ""), data.get("to", ""), data.get("content", "")
            )

        @app.route("/api/messages", methods=["GET", "OPTIONS"])
        def get_messages():
            with self._lock:
                msgs = [m.to_dict() for m in self._messages]
            return jsonify({"messages": msgs})

        @app.route("/api/logs", methods=["GET", "OPTIONS"])
        def get_logs():
            with self._lock:
                local_logs = [e.to_dict() for e in self._logs]
            system_logs = self._fetch_system_logs()
            all_logs = local_logs + system_logs
            all_logs.sort(key=lambda e: e["timestamp"], reverse=True)
            return jsonify({"logs": all_logs})

        @app.route("/api/policies", methods=["GET", "OPTIONS"])
        def get_policies():
            try:
                r = requests.get(
                    f"http://{self.controller_http_addr}/api/policies", timeout=3
                )
                return jsonify(r.json())
            except Exception as exc:
                return jsonify({"error": str(exc)}), 502

        @app.route("/api/policies/add", methods=["POST", "OPTIONS"])
        def add_policy():
            if request.method == "OPTIONS":
                return "", 204
            data = request.get_json(force=True)
            try:
                r = requests.post(
                    f"http://{self.controller_http_addr}/api/policies/add",
                    json=data, timeout=3,
                )
                symbol = "✓" if data.get("allowed") else "✗"
                self._add_log("info", "system", "Policy Added",
                              f"[{symbol}] {data['from']} → {data['to']}")
                return jsonify({"success": True})
            except Exception as exc:
                return jsonify({"error": str(exc)}), 502

        @app.route("/api/policies/remove", methods=["POST", "OPTIONS"])
        def remove_policy():
            if request.method == "OPTIONS":
                return "", 204
            data = request.get_json(force=True)
            try:
                requests.post(
                    f"http://{self.controller_http_addr}/api/policies/remove",
                    json=data, timeout=3,
                )
                self._add_log("info", "system", "Policy Removed",
                              f"{data['from']} → {data['to']}")
                return jsonify({"success": True})
            except Exception as exc:
                return jsonify({"error": str(exc)}), 502

        # Serve React frontend build if available
        frontend_build = Path(__file__).parent.parent / "frontend" / "build"
        if frontend_build.exists():
            @app.route("/", defaults={"path": ""})
            @app.route("/<path:path>")
            def serve_frontend(path):
                if path and (frontend_build / path).exists():
                    return send_from_directory(str(frontend_build), path)
                return send_from_directory(str(frontend_build), "index.html")

    # ------------------------------------------------------------------
    # Service creation
    # ------------------------------------------------------------------

    def _handle_create_service(self, name: str):
        with self._lock:
            if name in self._services:
                return jsonify({"error": "Service already exists"}), 409

        port = self._next_port
        self._next_port += 1

        try:
            node = Node(service_name=name, controller_addr=self.controller_addr, listen_port=port)
            node.start()
            node.authenticate()
        except Exception as exc:
            self._add_log("error", name, "Service Creation Failed", str(exc))
            return jsonify({"error": str(exc)}), 500

        record = ServiceRecord(name=name, port=port, node=node)
        with self._lock:
            self._services[name] = record

        self._add_log("success", name, "Service Created",
                      f"Port: {port}, NodeID: {node.node_id[:8]}")
        self._add_log("info", name, "Crypto Ready",
                      "Ed25519 keys + ChaCha20-Poly1305 AEAD encryption enabled")
        return jsonify(record.to_dict())

    # ------------------------------------------------------------------
    # Message sending
    # ------------------------------------------------------------------

    def _handle_send_message(self, from_: str, to: str, content: str):
        with self._lock:
            from_record = self._services.get(from_)
            to_record = self._services.get(to)

        if from_record is None:
            return jsonify({"error": "Source service not found"}), 404
        if to_record is None:
            return jsonify({"error": "Destination service not found"}), 404

        msg = MessageRecord(
            id_=str(time.time_ns()),
            from_=from_, to=to, content=content,
        )

        self._add_log("info", from_, "Sending Message", f"To: {to}, Content: {content}")

        def _do_send():
            target_addr = f"localhost:{to_record.port}"
            try:
                conn, channel = from_record.node.connect_to_peer(to, target_addr)

                self._add_log("info", from_, "Encrypting",
                              f"Using ChaCha20-Poly1305 AEAD for message to {to}")
                encrypted = channel.encrypt(content.encode("utf-8"))
                self._add_log("success", from_, "Message Encrypted",
                              f"{len(encrypted)} bytes ciphertext")

                conn.sendall(encrypted)
                conn.close()

                msg.status = "delivered"
                self._add_log("success", from_, "Message Delivered", f"To: {to} (encrypted)")
            except Exception as exc:
                msg.status = "failed"
                msg.error = str(exc)
                self._add_log("error", from_, "Message Failed", f"To {to}: {exc}")
            finally:
                with self._lock:
                    self._messages.append(msg)
                # Broadcast update via Socket.IO
                self.socketio.emit("message_update", msg.to_dict())

        threading.Thread(target=_do_send, daemon=True).start()

        return jsonify(msg.to_dict())

    # ------------------------------------------------------------------
    # System log fetching (from controller HTTP API)
    # ------------------------------------------------------------------

    def _fetch_system_logs(self) -> list:
        try:
            r = requests.get(
                f"http://{self.controller_http_addr}/api/system-logs", timeout=2
            )
            data = r.json()
            entries = []
            for sl in data.get("logs", []):
                entries.append({
                    "timestamp": sl.get("timestamp", ""),
                    "level": sl.get("level", "info"),
                    "service": sl.get("component", ""),
                    "event": sl.get("event", ""),
                    "details": sl.get("details", ""),
                })
            return entries
        except Exception as exc:
            log.warning(f"[API] Failed to fetch system logs: {exc}")
            return []

    # ------------------------------------------------------------------
    # Logging + WebSocket broadcast
    # ------------------------------------------------------------------

    def _add_log(self, level: str, service: str, event: str, details: str) -> None:
        entry = LogEntry(level=level, service=service, event=event, details=details)
        with self._lock:
            self._logs.append(entry)
            if len(self._logs) > 500:
                self._logs = self._logs[-500:]

        # Emit to all connected Socket.IO clients (replaces gorilla/websocket broadcast)
        self.socketio.emit("log", entry.to_dict())
        log.info(f"[{level}] [{service}] {event}: {details}")

    # ------------------------------------------------------------------
    # Start
    # ------------------------------------------------------------------

    def start(self) -> None:
        log.info(f"[API] Server started on port {self.port}")
        self._add_log("info", "system", "API Server Started",
                      f"Listening on port {self.port}")
        self.socketio.run(self.app, host="0.0.0.0", port=self.port,
                          use_reloader=False, log_output=False)


def main() -> None:
    controller_addr = "localhost:9001"
    controller_http_addr = "localhost:9002"
    api_port = 8080

    log.info("Starting Zero-Trust VPN Web Interface...")
    log.info(f"Make sure the controller is running on {controller_addr}")

    api = APIServer(api_port, controller_addr, controller_http_addr)
    log.info(f"Web interface will be available at http://localhost:{api_port}")
    api.start()


if __name__ == "__main__":
    main()
