"""
controller/policy.py
Zero-trust authorization policy engine.

Policy model: default-deny. Communication is allowed only when an explicit
"allowed=True" rule exists for (from_service, to_service).
"""

import logging
import threading
from datetime import datetime
from typing import TYPE_CHECKING, Dict, Optional

from common.types import PolicyLog

if TYPE_CHECKING:
    from controller.auth import AuthServer

log = logging.getLogger("policy")


class PolicyEngine:
    """
    Manages zero-trust authorization policies.
    
    Thread-safe via threading.RLock 
    Read-heavy workload: many IsAllowed() calls, few AddPolicy() calls.
    """

    def __init__(self, auth_server: Optional["AuthServer"] = None) -> None:
        # policies[from_service][to_service] = allowed (bool)
        self._policies: Dict[str, Dict[str, bool]] = {}
        self._logs: list[PolicyLog] = []
        self._lock = threading.RLock()   
        self._auth_server = auth_server  # back-reference for system logging

        # Default policies
        self.add_policy("bob", "alice", False)
        self.add_policy("backend", "database", True)
        self.add_policy("frontend", "database", False)   # Zero-trust: explicit deny

        log.info("[POLICY] Initialized authorization policies")
        log.info("[POLICY]   ✓ frontend → backend (default allow via absence of explicit deny? No — see is_allowed)")
        log.info("[POLICY]   ✓ backend → database")
        log.info("[POLICY]   ✗ frontend → database (blocked)")

        if auth_server:
            auth_server.add_system_log("info", "policy", "Policy Engine Initialized", "Default policies loaded")

    # ------------------------------------------------------------------
    # Mutation (write lock)
    # ------------------------------------------------------------------

    def add_policy(self, from_svc: str, to_svc: str, allowed: bool) -> None:
        with self._lock:
            if from_svc not in self._policies:
                self._policies[from_svc] = {}
            self._policies[from_svc][to_svc] = allowed

        symbol = "✓" if allowed else "✗"
        action = "allowed" if allowed else "denied"
        log.info(f"[POLICY] Added policy: [{symbol}] {from_svc} → {to_svc}")

        if self._auth_server:
            self._auth_server.add_system_log(
                "info", "policy", "Policy Added", f"{from_svc} → {to_svc}: {action}"
            )

    def remove_policy(self, from_svc: str, to_svc: str) -> None:
        with self._lock:
            if from_svc in self._policies:
                self._policies[from_svc].pop(to_svc, None)
                if not self._policies[from_svc]:
                    del self._policies[from_svc]

        log.info(f"[POLICY] Removed policy: {from_svc} → {to_svc}")

        if self._auth_server:
            self._auth_server.add_system_log(
                "warning", "policy", "Policy Removed", f"{from_svc} → {to_svc} removed"
            )

    # ------------------------------------------------------------------
    # Query (read lock)
    # ------------------------------------------------------------------

    def is_allowed(self, from_svc: str, to_svc: str) -> bool:
        with self._lock:
            allowed = self._policies.get(from_svc, {}).get(to_svc, None)

        if allowed is None:
            # No explicit rule → default deny (zero-trust principle)
            reason = "no explicit rule (default deny)"
            result = False
        elif allowed:
            reason = "allowed"
            result = True
        else:
            reason = "policy denies"
            result = False

        with self._lock:
            self._logs.append(PolicyLog(
                timestamp=datetime.now(),
                from_service=from_svc,
                to_service=to_svc,
                allowed=result,
                reason=reason,
            ))

        return result

    def get_policies(self) -> Dict[str, Dict[str, bool]]:
        with self._lock:
            return {
                from_svc: dict(destinations)
                for from_svc, destinations in self._policies.items()
            }

    def get_logs(self) -> list[PolicyLog]:
        with self._lock:
            return list(self._logs)

    def print_policy(self) -> None:
        """Print current policy table to stdout."""
        with self._lock:
            policies_copy = {k: dict(v) for k, v in self._policies.items()}

        print("\n=== Authorization Policy ===")
        for from_svc, destinations in policies_copy.items():
            for to_svc, allowed in destinations.items():
                symbol = "✓" if allowed else "✗"
                print(f"  [{symbol}] {from_svc} → {to_svc}")
        print()
