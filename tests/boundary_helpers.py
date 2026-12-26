"""Shared fixtures for the policy-boundary regression tests."""

from __future__ import annotations

import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vmga import FakeGmailBackend, SQLiteStateStore, VMGABroker, VMGAExecutor, VMGAGmailAdapter

KINETIC = [
    "create_draft", "send", "forward", "archive", "delete",
    "apply_label", "download_attachment", "mark_read", "move",
]
INTERNAL = {"internal_domains": ["example.com"]}
BASE_RULES = {"allowed_actions": ["read", *KINETIC], "domain_policy": INTERNAL}


class SwitchableLedger:
    """In-memory ledger that can be told to fail like a full disk."""

    def __init__(self):
        self.events = []
        self.fail = False

    def append(self, event):
        if self.fail:
            raise OSError("disk full")
        self.events.append(event)


class FakeVesta:
    def __init__(self):
        self.audit_ledger = SwitchableLedger()

    def execute(self, request, handler):
        output = handler(request)

        class Result:
            request_id = request.request_id
            duration_ms = 1
            tool_output = output

        return Result()


class Rig:
    """One broker process: adapter, broker, executor and fake mailbox."""

    def __init__(self, db_path, rules=None, *, backend=None, **adapter_kwargs):
        adapter_kwargs.setdefault("approval_secret", "test_secret")
        self.backend = backend or FakeGmailBackend()
        self.adapter = VMGAGmailAdapter(
            FakeVesta(), "test", {**BASE_RULES, **(rules or {})},
            state_store=SQLiteStateStore(str(db_path)), **adapter_kwargs,
        )
        self.executor = VMGAExecutor(self.adapter, self.backend)
        self.broker = VMGABroker(self.adapter, self.executor, backend=self.backend)
        self.ledger = self.adapter.vesta.audit_ledger

    def propose(self, action="send", **fields):
        payload = {"action": action, "actor_id": "agent_1", **fields}
        if action in {"send", "forward", "create_draft"}:
            payload.setdefault("recipients", ["me@example.com"])
            payload.setdefault("content", "hello")
            payload.setdefault("justification", "test")
        return self.broker.propose(payload)

    def approve(self, proposal, approver="operator_1"):
        token = self.adapter.compute_approval_token(proposal["proposal_id"], proposal["proposal_hash"], approver)
        return token, self.adapter.approve_proposal(proposal["proposal_id"], approver, token)

    def execute(self, proposal, token=""):
        return self.executor.execute_approved(proposal["proposal_id"], proposal["proposal_hash"], token)

    def sign(self, key, proposal, nonce="nonce-1234567890abcdef"):
        window = self.adapter.approval_time_window()
        payload = self.adapter.approval_signature_payload(
            proposal["proposal_id"], "operator_1", time_window=window, approval_nonce=nonce, key_id="k1",
        )
        signature = base64.b64encode(key.sign(self.adapter.canonical_approval_signature_payload(payload))).decode()
        return self.adapter.approve_proposal(
            proposal["proposal_id"], "operator_1", signature=signature, time_window=window,
            approval_nonce=nonce, key_id="k1",
        )

    def events(self, event_type):
        return [event for event in self.ledger.events if event["event_type"] == event_type]


def signature_mode(key: Ed25519PrivateKey, status: str = "active") -> dict:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    entry = {"key_id": "k1", "algorithm": "ed25519", "status": status, "public_key": base64.b64encode(raw).decode()}
    return {"approval_auth": "signature", "approval_public_keys": {"operator_1": [entry]}, "approval_secret": None}
