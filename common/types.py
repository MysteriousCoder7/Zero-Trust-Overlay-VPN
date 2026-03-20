"""
common/types.py
Shared data structures for the Zero-Trust VPN system.
All JSON serialization is handled via dataclasses + custom to_dict/from_dict helpers
"""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
import base64


# ---------------------------------------------------------------------------
# Helpers: encode/decode raw bytes as base64 strings for JSON transport
# ---------------------------------------------------------------------------

def bytes_to_b64(data: bytes) -> str:
    return base64.b64encode(data).decode("utf-8")

def b64_to_bytes(s: str) -> bytes:
    return base64.b64decode(s)


# ---------------------------------------------------------------------------
# Core certificate / auth structures
# ---------------------------------------------------------------------------

@dataclass
class Certificate:
    node_id: str                    # SHA-256 hex of public key
    service_name: str               # e.g. "frontend", "backend"
    public_key: bytes               # Ed25519 public key (32 bytes)
    issued_at: datetime
    expires_at: datetime
    controller_sig: bytes           # Controller's Ed25519 signature
    nonce: bytes                    # The challenge nonce that was signed

    def to_dict(self) -> dict:
        return {
            "node_id": self.node_id,
            "service_name": self.service_name,
            "public_key": bytes_to_b64(self.public_key),
            "issued_at": self.issued_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "controller_sig": bytes_to_b64(self.controller_sig),
            "nonce": bytes_to_b64(self.nonce),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Certificate":
        return cls(
            node_id=d["node_id"],
            service_name=d["service_name"],
            public_key=b64_to_bytes(d["public_key"]),
            issued_at=datetime.fromisoformat(d["issued_at"]),
            expires_at=datetime.fromisoformat(d["expires_at"]),
            controller_sig=b64_to_bytes(d["controller_sig"]),
            nonce=b64_to_bytes(d["nonce"]),
        )


@dataclass
class CertificateRequest:
    node_id: str
    service_name: str
    public_key: bytes               # Ed25519 public key

    def to_dict(self) -> dict:
        return {
            "node_id": self.node_id,
            "service_name": self.service_name,
            "public_key": bytes_to_b64(self.public_key),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "CertificateRequest":
        return cls(
            node_id=d["node_id"],
            service_name=d["service_name"],
            public_key=b64_to_bytes(d["public_key"]),
        )


@dataclass
class ChallengeResponse:
    nonce: bytes
    expires_at: datetime

    def to_dict(self) -> dict:
        return {
            "nonce": bytes_to_b64(self.nonce),
            "expires_at": self.expires_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "ChallengeResponse":
        return cls(
            nonce=b64_to_bytes(d["nonce"]),
            expires_at=datetime.fromisoformat(d["expires_at"]),
        )


@dataclass
class SignedChallenge:
    nonce: bytes
    signature: bytes

    def to_dict(self) -> dict:
        return {
            "nonce": bytes_to_b64(self.nonce),
            "signature": bytes_to_b64(self.signature),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "SignedChallenge":
        return cls(
            nonce=b64_to_bytes(d["nonce"]),
            signature=b64_to_bytes(d["signature"]),
        )


@dataclass
class CertificateResponse:
    certificate: Optional[Certificate] = None
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "certificate": self.certificate.to_dict() if self.certificate else None,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "CertificateResponse":
        cert = Certificate.from_dict(d["certificate"]) if d.get("certificate") else None
        return cls(certificate=cert, error=d.get("error", ""))


# ---------------------------------------------------------------------------
# Tunnel / peer structures
# ---------------------------------------------------------------------------

@dataclass
class TunnelRequest:
    from_node_id: str
    from_service: str
    to_node_id: str
    to_service: str
    certificate: Optional[Certificate] = None   # Requester's current cert

    def to_dict(self) -> dict:
        return {
            "from_node_id": self.from_node_id,
            "from_service": self.from_service,
            "to_node_id": self.to_node_id,
            "to_service": self.to_service,
            "certificate": self.certificate.to_dict() if self.certificate else None,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "TunnelRequest":
        cert = Certificate.from_dict(d["certificate"]) if d.get("certificate") else None
        return cls(
            from_node_id=d["from_node_id"],
            from_service=d["from_service"],
            to_node_id=d["to_node_id"],
            to_service=d["to_service"],
            certificate=cert,
        )


@dataclass
class TunnelResponse:
    accepted: bool
    reason: str
    certificate: Optional[Certificate] = None   # Responder's cert (mutual auth)

    def to_dict(self) -> dict:
        return {
            "accepted": self.accepted,
            "reason": self.reason,
            "certificate": self.certificate.to_dict() if self.certificate else None,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "TunnelResponse":
        cert = Certificate.from_dict(d["certificate"]) if d.get("certificate") else None
        return cls(accepted=d["accepted"], reason=d["reason"], certificate=cert)


# ---------------------------------------------------------------------------
# Log structures (used by HTTP API / frontend)
# ---------------------------------------------------------------------------

@dataclass
class SystemLog:
    timestamp: datetime
    level: str          # "info" | "success" | "error" | "warning"
    component: str      # "controller" | "auth" | "policy" | "crypto" …
    event: str
    details: str
    node_id: str = ""
    service: str = ""

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp.isoformat(),
            "level": self.level,
            "component": self.component,
            "event": self.event,
            "details": self.details,
            "nodeId": self.node_id,
            "service": self.service,
        }


@dataclass
class AuthLog:
    timestamp: datetime
    node_id: str
    service_name: str
    action: str         # "requested" | "challenged" | "signed" | "verified" | "issued" | "denied"
    reason: str = ""
    success: bool = True


@dataclass
class PolicyLog:
    timestamp: datetime
    from_service: str
    to_service: str
    allowed: bool
    reason: str


@dataclass
class ConnectionLog:
    timestamp: datetime
    from_service: str
    to_service: str
    established: bool
    reason: str = ""
    certificate_expires_at: Optional[datetime] = None
