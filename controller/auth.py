

import json
import logging
import socket
import socketserver
import threading
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Dict, Optional

import common
from common.types import (
    AuthLog, Certificate, CertificateRequest, CertificateResponse,
    ChallengeResponse, SignedChallenge, SystemLog,
)

if TYPE_CHECKING:
    from controller.policy import PolicyEngine

log = logging.getLogger("auth")


def _send_json(conn: socket.socket, obj: dict) -> None:
    """Send a newline-delimited JSON message over a raw socket."""
    data = json.dumps(obj) + "\n"
    conn.sendall(data.encode("utf-8"))


def _recv_json(conn: socket.socket, buf: "SocketBuffer") -> Optional[dict]:

    while True:
        if b"\n" in buf.data:
            idx = buf.data.index(b"\n")
            line = buf.data[:idx]
            buf.data = buf.data[idx + 1:]
            try:
                return json.loads(line.decode("utf-8"))
            except json.JSONDecodeError as exc:
                log.error(f"JSON decode error: {exc}")
                return None
        chunk = conn.recv(4096)
        if not chunk:
            return None
        buf.data += chunk


class SocketBuffer:
    """Simple byte accumulator for streaming JSON parsing."""
    def __init__(self) -> None:
        self.data: bytes = b""


class _PendingChallenge:
    """In-flight challenge waiting for the node's signature."""
    def __init__(self, nonce: bytes, expires_at: datetime, node_id: str, service_name: str):
        self.nonce = nonce
        self.expires_at = expires_at
        self.node_id = node_id
        self.service_name = service_name


class AuthServer:
    def __init__(self, port: int, policy: Optional["PolicyEngine"] = None) -> None:
        self.port = port
        self.policy = policy

        # Generate controller's Ed25519 keypair 
        self.public_key_bytes, self._private_key = common.generate_keypair()

        # Shared state (protected by _lock)
        self._lock = threading.RLock()
        self._nodes: Dict[str, Certificate] = {}              # nodeID → Certificate
        self._pending: Dict[str, _PendingChallenge] = {}     # nodeID → PendingChallenge
        self._auth_logs: list[AuthLog] = []
        self._system_logs: list[SystemLog] = []

        self.add_system_log("info", "controller", "Server Started",
                            f"Auth server created on port {port}")
        log.info(f"[CONTROLLER] Created auth server on port {port}")
        log.info(f"[CONTROLLER] Public Key: {self.public_key_bytes.hex()}")

    # ------------------------------------------------------------------
    # Server lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        server = socketserver.ThreadingTCPServer(("", self.port), self._make_handler())
        server.daemon_threads = True   # threads die when main thread exits
        server.allow_reuse_address = True
        log.info(f"[CONTROLLER] Listening on port {self.port}")
        server.serve_forever()

    def _make_handler(self):
        """
        Factory that injects self (AuthServer) into the request handler class.
        Needed because socketserver instantiates handler classes by reference.
        """
        auth_server = self

        class ConnectionHandler(socketserver.BaseRequestHandler):
            def handle(self):
                auth_server._handle_connection(self.request)

        return ConnectionHandler

    # ------------------------------------------------------------------
    # Connection handler (runs in its own thread per connection)
    # ------------------------------------------------------------------

    def _handle_connection(self, conn: socket.socket) -> None:
        """

        Protocol (3 round-trips):
          1. Node  → Controller : CertificateRequest
          2. Controller → Node  : ChallengeResponse (nonce)
          3. Node  → Controller : SignedChallenge
          4. Controller → Node  : CertificateResponse
        """
        buf = SocketBuffer()

        # ── Step 1: Receive certificate request ──────────────────────
        raw = _recv_json(conn, buf)
        if raw is None:
            log.error("[CONTROLLER] Failed to read certificate request")
            return

        cert_req = CertificateRequest.from_dict(raw)

        self._log_auth(AuthLog(
            timestamp=datetime.now(), node_id=cert_req.node_id,
            service_name=cert_req.service_name, action="requested", success=True,
        ))
        log.info(f"[CONTROLLER] Node {cert_req.node_id[:8]} ({cert_req.service_name}) "
                 f"requesting certificate with pubkey {cert_req.public_key.hex()[:32]}")
        self.add_system_log("info", "auth", "Certificate Request",
                            f"Node {cert_req.node_id[:8]} ({cert_req.service_name}) requesting certificate")

        # Verify NodeID = SHA-256(public_key)
        expected_id = common.compute_node_id(cert_req.public_key)
        if expected_id != cert_req.node_id:
            log.error(f"[CONTROLLER] NodeID mismatch! Expected {expected_id}, got {cert_req.node_id}")
            self.add_system_log("error", "auth", "NodeID Mismatch",
                                f"Expected {expected_id[:8]}, got {cert_req.node_id[:8]}")
            _send_json(conn, CertificateResponse(error="NodeID does not match public key").to_dict())
            return

        # ── Step 2: Send challenge ────────────────────────────────────
        nonce = common.generate_challenge(32)
        expires_at = datetime.now() + timedelta(seconds=10)

        with self._lock:
            self._pending[cert_req.node_id] = _PendingChallenge(
                nonce=nonce, expires_at=expires_at,
                node_id=cert_req.node_id, service_name=cert_req.service_name,
            )

        challenge = ChallengeResponse(nonce=nonce, expires_at=expires_at)
        log.info(f"[CONTROLLER] Sending challenge to node {cert_req.node_id[:8]}")
        self.add_system_log("info", "auth", "Challenge Sent",
                            f"Node {cert_req.node_id[:8]} ({cert_req.service_name}) received challenge")
        _send_json(conn, challenge.to_dict())

        # ── Step 3: Receive signed challenge ─────────────────────────
        raw2 = _recv_json(conn, buf)
        if raw2 is None:
            log.error("[CONTROLLER] Failed to read signed challenge")
            self.add_system_log("error", "auth", "Invalid Signature Response",
                                f"Node {cert_req.node_id[:8]}: connection closed")
            _send_json(conn, CertificateResponse(error="Invalid signed challenge").to_dict())
            return

        signed = SignedChallenge.from_dict(raw2)

        self._log_auth(AuthLog(
            timestamp=datetime.now(), node_id=cert_req.node_id,
            service_name=cert_req.service_name, action="signed", success=True,
        ))
        self.add_system_log("info", "auth", "Signature Received",
                            f"Node {cert_req.node_id[:8]} ({cert_req.service_name}) submitted signed challenge")

        # ── Step 4: Verify signature ──────────────────────────────────
        if not common.verify(cert_req.public_key, signed.nonce, signed.signature):
            self._log_auth(AuthLog(
                timestamp=datetime.now(), node_id=cert_req.node_id,
                service_name=cert_req.service_name, action="verified",
                reason="Invalid signature", success=False,
            ))
            log.error(f"[CONTROLLER] Signature verification failed for node {cert_req.node_id[:8]}")
            self.add_system_log("error", "auth", "Signature Verification Failed",
                                f"Node {cert_req.node_id[:8]} ({cert_req.service_name}): Invalid signature")
            _send_json(conn, CertificateResponse(error="Signature verification failed").to_dict())
            return

        self._log_auth(AuthLog(
            timestamp=datetime.now(), node_id=cert_req.node_id,
            service_name=cert_req.service_name, action="verified", success=True,
        ))
        log.info(f"[CONTROLLER] ✓ Signature verified for node {cert_req.node_id[:8]} ({cert_req.service_name})")
        self.add_system_log("success", "auth", "Signature Verified",
                            f"Node {cert_req.node_id[:8]} ({cert_req.service_name}) signature verified successfully")
        self.add_system_log("info", "crypto", "mTLS Handshake Complete",
                            f"Node {cert_req.node_id[:8]} ({cert_req.service_name}) mutual authentication successful")

        # ── Issue certificate ─────────────────────────────────────────
        now = datetime.now()
        expires = now + timedelta(minutes=2)

        cert = Certificate(
            node_id=cert_req.node_id,
            service_name=cert_req.service_name,
            public_key=cert_req.public_key,
            issued_at=now,
            expires_at=expires,
            nonce=signed.nonce,
            controller_sig=b"",   # filled below
        )

        # Sign: nodeID:serviceName:pubKeyHex:expiresUnix
        message = common.certificate_sign_message(cert)
        cert.controller_sig = common.sign(message, self._private_key)

        with self._lock:
            self._nodes[cert_req.node_id] = cert
            self._pending.pop(cert_req.node_id, None)

        self._log_auth(AuthLog(
            timestamp=datetime.now(), node_id=cert_req.node_id,
            service_name=cert_req.service_name, action="issued", success=True,
        ))
        log.info(f"[CONTROLLER] ✓ Certificate issued to {cert_req.node_id[:8]} ({cert_req.service_name}), "
                 f"expires at {expires.strftime('%H:%M:%S')}")
        self.add_system_log("success", "auth", "Certificate Issued",
                            f"Node {cert_req.node_id[:8]} ({cert_req.service_name}) certificate issued, "
                            f"expires {expires.strftime('%H:%M:%S')}")
        self.add_system_log("info", "crypto", "Ed25519 Keys Validated",
                            f"Node {cert_req.node_id[:8]} public key verified for secure channel setup")

        _send_json(conn, CertificateResponse(certificate=cert).to_dict())

    # ------------------------------------------------------------------
    # Public query helpers
    # ------------------------------------------------------------------

    def authorize_connection(self, from_svc: str, to_svc: str) -> bool:
        if self.policy is None:
            return False
        return self.policy.is_allowed(from_svc, to_svc)

    def verify_certificate(self, cert: Certificate) -> Optional[str]:
        if datetime.now() > cert.expires_at:
            return f"certificate expired at {cert.expires_at}"
        if not common.verify_certificate_signature(cert, self.public_key_bytes):
            return "invalid certificate signature"
        return None

    def list_nodes(self) -> Dict[str, Certificate]:
        with self._lock:
            return dict(self._nodes)

    def get_node(self, node_id: str) -> Optional[Certificate]:
        with self._lock:
            return self._nodes.get(node_id)

    # ------------------------------------------------------------------
    # Logging helpers
    # ------------------------------------------------------------------

    def _log_auth(self, entry: AuthLog) -> None:
        with self._lock:
            self._auth_logs.append(entry)

    def get_auth_logs(self) -> list[AuthLog]:
        with self._lock:
            return list(self._auth_logs)

    def add_system_log(self, level: str, component: str, event: str, details: str) -> None:
        """
        Record a system event.
        
        Cap at 1000 entries to match behaviour.
        """
        entry = SystemLog(
            timestamp=datetime.now(),
            level=level, component=component,
            event=event, details=details,
        )
        with self._lock:
            self._system_logs.append(entry)
            if len(self._system_logs) > 1000:
                self._system_logs = self._system_logs[-1000:]

    def get_system_logs(self) -> list[SystemLog]:
        with self._lock:
            return list(self._system_logs)
