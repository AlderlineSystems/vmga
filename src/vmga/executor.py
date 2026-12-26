"""VMGA execution helpers."""

from __future__ import annotations

from typing import Any, Dict

from .vmga_adapter import VMGAGmailAdapter


class VMGAExecutor:
    def __init__(self, adapter: VMGAGmailAdapter, backend: Any):
        self.adapter = adapter
        self.backend = backend

    def execute_approved(self, proposal_id: str, proposal_hash: str, approval_token: str) -> Dict[str, Any]:
        def handler(_request: Any) -> Dict[str, Any]:
            # Runs under the adapter lock, so this is the record just consumed.
            approval = self.adapter.approvals[proposal_id]
            return self.backend.execute(approval.action, approval.to_execution_payload())

        return self.adapter.execute_approved(proposal_id, proposal_hash, approval_token, handler)
