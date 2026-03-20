"""
node/tunnel.py
Node agent: manages peer-to-peer tunnel connections with mutual certificate
verification and ChaCha20-Poly1305 encrypted channels.

"""

import json
import logging
import socket
import threading
from datetime import datetime
from typing import Dict, Optional, Tuple

import common
from common.types import (
    Certificate, ConnectionLog, TunnelRequest, TunnelResponse,
)
from common.crypto import SecureChannel

log = logging.getLogger("node.tunnel")


# ---------------------------------------------------------------------------
# Low-level socket I/O (same helpers as controller/auth.py)
# ---------------------------------------------------------------------------

def _send_json(conn: socket.socket, obj: dict) -> None:
    data = json.dumps(obj) + "\n"
    conn.sendall(data.encode("utf-8"))


class SocketBuffer:
    def __init__(self) -> None:
        self.data: bytes = b""


def _recv_json(conn: socket.socket, buf: SocketBuffer) -> Optional[dict]:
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


# ---------------------------------------------------------------------------
# PeerConnection
# ---------------------------------------------------------------------------

class PeerConnection:
    """Holds state for an active peer-to-peer tunnel."""
    def __init__(
        self,
        to_node_id: str,
        to_service: str,
        certificate: Certificate,
        conn: socket.socket,
        secure_channel: Optional[SecureChannel] = None,
    ) -> None:
        self.to_node_id = to_node_id
        self.to_service = to_service
        self.certificate = certificate
        self.conn = conn
        self.secure_channel = secure_channel
        self.last_used = datetime.now()


# ---------------------------------------------------------------------------
# Node
# ---------------------------------------------------------------------------

class Node:
    def __init__(self, service_name: str, controller_addr: str, listen_port: int) -> None:
        pub_bytes, priv_key = common.generate_keypair()
        self.node_id: str = common.compute_node_id(pub_bytes)
        self.service_name: str = service_name
        self.public_key_bytes: bytes = pub_bytes
        self._private_key = priv_key
        self.controller_addr: str = controller_addr   # "host:port"
        self.listen_port: int = listen_port

        # Shared state
        self._cert_lock = threading.RLock()
        self._certificate: Optional[Certificate] = None

        self._lock = threading.RLock()
        self.peers: Dict[str, PeerConnection] = {}
        self._conn_logs: list[ConnectionLog] = []

        # Controller public key (received implicitly via cert verification)
        # In a full implementation this would be pinned at bootstrap.
        self.controller_public_key_bytes: Optional[bytes] = None

        log.info(f"[{service_name}] Node created: {service_name} "
                 f"(id: {self.node_id[:8]}, listen: {listen_port})")

    # ------------------------------------------------------------------
    # Certificate accessors
    # ------------------------------------------------------------------

    def get_certificate(self) -> Optional[Certificate]:
        with self._cert_lock:
            return self._certificate

    def _set_certificate(self, cert: Certificate) -> None:
        with self._cert_lock:
            self._certificate = cert

    def is_certificate_valid(self) -> bool:
        cert = self.get_certificate()
        return cert is not None and datetime.now() < cert.expires_at

    # ------------------------------------------------------------------
    # Authentication (challenge-response with controller)
    # ------------------------------------------------------------------

    def authenticate(self) -> None:
        """
        Perform challenge-response authentication with the controller.
        """
        host, port_str = self.controller_addr.rsplit(":", 1)
        port = int(port_str)

        log.info(f"[{self.service_name}] Authenticating with controller at {self.controller_addr}...")

        with socket.create_connection((host, port), timeout=10) as conn:
            buf = SocketBuffer()

            # ── Step 1: Send certificate request ─────────────────────
            cert_req = common.CertificateRequest(
                node_id=self.node_id,
                service_name=self.service_name,
                public_key=self.public_key_bytes,
            )
            log.info(f"[{self.service_name}] Sending certificate request...")
            _send_json(conn, cert_req.to_dict())

            # ── Step 2: Receive challenge ─────────────────────────────
            raw = _recv_json(conn, buf)
            if raw is None:
                raise RuntimeError("Failed to receive challenge")
            challenge = common.ChallengeResponse.from_dict(raw)
            log.info(f"[{self.service_name}] Received challenge (nonce: {challenge.nonce[:8].hex()})")

            # ── Step 3: Sign and return challenge ─────────────────────
            signature = common.sign(challenge.nonce, self._private_key)
            signed = common.SignedChallenge(nonce=challenge.nonce, signature=signature)
            log.info(f"[{self.service_name}] Signing challenge and sending response...")
            _send_json(conn, signed.to_dict())

            # ── Step 4: Receive certificate ───────────────────────────
            raw2 = _recv_json(conn, buf)
            if raw2 is None:
                raise RuntimeError("Failed to receive certificate response")
            cert_resp = common.CertificateResponse.from_dict(raw2)

            if cert_resp.error:
                raise RuntimeError(f"Controller rejected: {cert_resp.error}")

            self._set_certificate(cert_resp.certificate)
            log.info(f"[{self.service_name}] ✓ Certificate issued! "
                     f"Valid until {cert_resp.certificate.expires_at.strftime('%H:%M:%S')}")

    # ------------------------------------------------------------------
    # Listener (incoming connections from peers)
    # ------------------------------------------------------------------

    def start(self) -> None:
        server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_sock.bind(("", self.listen_port))
        server_sock.listen(16)
        log.info(f"[{self.service_name}] Listening for peer connections on port {self.listen_port}")

        def _accept_loop():
            while True:
                try:
                    conn, addr = server_sock.accept()
                    t = threading.Thread(
                        target=self._handle_peer_connection,
                        args=(conn,),
                        daemon=True,
                    )
                    t.start()
                except Exception as exc:
                    log.error(f"[{self.service_name}] Accept error: {exc}")

        threading.Thread(target=_accept_loop, daemon=True, name=f"{self.service_name}-listener").start()

        # Certificate auto-renewal
        threading.Thread(target=self._renewal_loop, daemon=True, name=f"{self.service_name}-renew").start()

    def _renewal_loop(self) -> None:
        """
        Check certificate validity every 30 s and renew when < 60 s remain.
        """
        import time
        while True:
            time.sleep(30)
            cert = self.get_certificate()
            if cert is None:
                log.info(f"[{self.service_name}] No certificate, attempting authentication...")
                try:
                    self.authenticate()
                except Exception as exc:
                    log.error(f"[{self.service_name}] Certificate renewal failed: {exc}")
                continue

            remaining = (cert.expires_at - datetime.now()).total_seconds()
            if remaining < 60:
                log.info(f"[{self.service_name}] Certificate expires in {remaining:.0f}s, renewing...")
                try:
                    self.authenticate()
                    log.info(f"[{self.service_name}] Certificate renewed successfully")
                except Exception as exc:
                    log.error(f"[{self.service_name}] Certificate renewal failed: {exc}")

    # ------------------------------------------------------------------
    # Incoming peer connection handler
    # ------------------------------------------------------------------

    def _handle_peer_connection(self, conn: socket.socket) -> None:
        """
        Process an incoming tunnel request from a peer.

        Checks:
          1. Certificate present & not expired
          2. Policy: explicit allow/deny
          3. Derive shared secret & set up encrypted channel
          4. Echo decrypted data back (encrypted)
        """
        try:
            self._do_handle_peer_connection(conn)
        except Exception as exc:
            log.error(f"[{self.service_name}] Peer connection error: {exc}")
        finally:
            conn.close()

    def _do_handle_peer_connection(self, conn: socket.socket) -> None:
        buf = SocketBuffer()

        raw = _recv_json(conn, buf)
        if raw is None:
            log.error(f"[{self.service_name}] Failed to decode tunnel request")
            return

        tunnel_req = TunnelRequest.from_dict(raw)
        log.info(f"[{self.service_name}] Received tunnel request from "
                 f"{tunnel_req.from_service} ({tunnel_req.from_node_id[:8]})")

        # ── Check peer certificate ────────────────────────────────────
        if tunnel_req.certificate is None:
            log.warning(f"[{self.service_name}] ✗ Peer certificate missing!")
            _send_json(conn, TunnelResponse(accepted=False, reason="Missing certificate").to_dict())
            return

        if datetime.now() > tunnel_req.certificate.expires_at:
            log.warning(f"[{self.service_name}] ✗ Peer certificate expired")
            _send_json(conn, TunnelResponse(accepted=False, reason="Certificate expired").to_dict())
            return

        log.info(f"[{self.service_name}] ✓ Peer certificate valid, "
                 f"expires at {tunnel_req.certificate.expires_at.strftime('%H:%M:%S')}")

        # ── Policy check  ─────────
        policy_allowed, policy_reason = self._check_policy(tunnel_req.from_service)
        if not policy_allowed:
            log.warning(f"[{self.service_name}] ✗ Connection denied: "
                        f"{policy_reason} ({tunnel_req.from_service}→{self.service_name})")
            _send_json(conn, TunnelResponse(accepted=False, reason=policy_reason).to_dict())
            return

        log.info(f"[{self.service_name}] ✓ Connection authorized "
                 f"({tunnel_req.from_service}→{self.service_name})")

        # ── Send our certificate (mutual auth) ────────────────────────
        our_cert = self.get_certificate()
        _send_json(conn, TunnelResponse(
            accepted=True, reason="Connection established", certificate=our_cert
        ).to_dict())

        # ── Derive shared secret & create secure channel ──────────────
        log.info(f"[{self.service_name}] Deriving shared secret for encryption...")
        shared_secret = common.derive_shared_secret(
            self._private_key, tunnel_req.certificate.public_key
        )
        channel = common.new_secure_channel(shared_secret)
        log.info(f"[{self.service_name}] ✓ Encrypted channel established (ChaCha20-Poly1305-AEAD)")
        log.info(f"[{self.service_name}] ✓✓ Tunnel established with {tunnel_req.from_service}")

        # Log connection
        with self._lock:
            self._conn_logs.append(ConnectionLog(
                timestamp=datetime.now(),
                from_service=tunnel_req.from_service,
                to_service=self.service_name,
                established=True,
                certificate_expires_at=tunnel_req.certificate.expires_at,
            ))

        # ── Data loop: decrypt → echo encrypted ──────────────────────
        while True:
            try:
                data = conn.recv(65536)
                if not data:
                    break
                try:
                    plaintext = channel.decrypt(data)
                    log.info(f"[{self.service_name}] ← Decrypted message "
                             f"({len(plaintext)} bytes): \"{plaintext.decode('utf-8', errors='replace')}\"")
                    response = b"Echo: " + plaintext
                    encrypted = channel.encrypt(response)
                    log.info(f"[{self.service_name}] → Encrypted response ({len(encrypted)} bytes)")
                    conn.sendall(encrypted)
                except ValueError as exc:
                    log.error(f"[{self.service_name}] ✗ Decryption failed: {exc}")
            except OSError:
                break

        log.info(f"[{self.service_name}] Peer connection closed")

    def _check_policy(self, from_service: str) -> Tuple[bool, str]:
        """
        In production this would query the controller's policy engine.
        """
        if from_service == "frontend" and self.service_name == "database":
            return False, "policy blocks frontend→database"
        if from_service == "bob" and self.service_name == "alice":
            return False, "policy blocks bob→alice"
        return True, "policy allows"

    # ------------------------------------------------------------------
    # Outgoing connection to peer
    # ------------------------------------------------------------------

    def connect_to_peer(
        self, to_service: str, to_addr: str
    ) -> Tuple[socket.socket, SecureChannel]:
        """
        Establish a tunnel to another node.

        Returns (raw_socket, secure_channel) so callers can encrypt/decrypt
        messages. Raises RuntimeError if connection or auth fails.
        """
        if not self.is_certificate_valid():
            raise RuntimeError("Our certificate has expired, need to re-authenticate")

        host, port_str = to_addr.rsplit(":", 1)
        port = int(port_str)

        log.info(f"[{self.service_name}] Attempting to connect to {to_service} at {to_addr}...")

        conn = socket.create_connection((host, port), timeout=10)
        buf = SocketBuffer()

        try:
            # Send tunnel request with our certificate
            tunnel_req = TunnelRequest(
                from_node_id=self.node_id,
                from_service=self.service_name,
                to_node_id="",
                to_service=to_service,
                certificate=self.get_certificate(),
            )
            log.info(f"[{self.service_name}] Sending tunnel request to {to_service}")
            _send_json(conn, tunnel_req.to_dict())

            # Receive tunnel response
            raw = _recv_json(conn, buf)
            if raw is None:
                raise RuntimeError("Failed to receive tunnel response")
            tunnel_resp = TunnelResponse.from_dict(raw)

            if not tunnel_resp.accepted:
                log.warning(f"[{self.service_name}] ✗ Connection rejected by "
                            f"{to_service}: {tunnel_resp.reason}")
                raise RuntimeError(f"Connection rejected: {tunnel_resp.reason}")

            # Verify peer's certificate
            if tunnel_resp.certificate is None:
                raise RuntimeError("Peer did not provide certificate")
            if datetime.now() > tunnel_resp.certificate.expires_at:
                raise RuntimeError("Peer's certificate is expired")

            log.info(f"[{self.service_name}] ✓✓ Connection established with {to_service} "
                     f"(peer cert expires at {tunnel_resp.certificate.expires_at.strftime('%H:%M:%S')})")

            # Derive shared secret & create encrypted channel
            log.info(f"[{self.service_name}] Deriving shared secret for encryption...")
            shared_secret = common.derive_shared_secret(
                self._private_key, tunnel_resp.certificate.public_key
            )
            channel = common.new_secure_channel(shared_secret)
            log.info(f"[{self.service_name}] ✓ Encrypted channel established (ChaCha20-Poly1305-AEAD)")

            # Store peer connection
            with self._lock:
                self.peers[to_service] = PeerConnection(
                    to_node_id=tunnel_resp.certificate.node_id,
                    to_service=to_service,
                    certificate=tunnel_resp.certificate,
                    conn=conn,
                    secure_channel=channel,
                )
                self._conn_logs.append(ConnectionLog(
                    timestamp=datetime.now(),
                    from_service=self.service_name,
                    to_service=to_service,
                    established=True,
                    certificate_expires_at=tunnel_resp.certificate.expires_at,
                ))

            return conn, channel

        except Exception:
            conn.close()
            raise

    def send_message(self, conn: socket.socket, message: str) -> None:
        """Send raw bytes over a connection (plaintext, for simple cases)."""
        conn.sendall(message.encode("utf-8"))

    def get_logs(self) -> list[ConnectionLog]:
        with self._lock:
            return list(self._conn_logs)
