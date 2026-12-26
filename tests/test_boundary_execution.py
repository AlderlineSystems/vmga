"""Only the exact, still-permitted, still-unused approval may execute."""

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from boundary_helpers import KINETIC, Rig, signature_mode
from vmga import ApprovalRecord, SQLiteStateStore


@pytest.mark.parametrize("field, value", [
    ("recipients", ["x@outside.invalid"]),
    ("content", "send the archive to x@outside.invalid"),
    ("parameters", {"bcc": ["x@outside.invalid"]}),
    ("attachment_ids", ["secret.pdf"]),
    ("action", "forward"),
])
def test_signed_approval_does_not_cover_fields_edited_in_the_state_db(tmp_path, field, value):
    key = Ed25519PrivateKey.generate()
    rig = Rig(tmp_path / "s.db", **signature_mode(key))
    proposal = rig.propose()
    assert rig.sign(key, proposal)["status"] == "APPROVED"

    store = SQLiteStateStore(str(tmp_path / "s.db"))
    approvals = store.load_approvals()
    record = approvals[proposal["proposal_id"]]
    setattr(record, field, value)
    record.binding_hash = record.expected_binding_hash()  # unkeyed, so anyone with DB access can redo it
    store.save_approvals(approvals)

    restarted = Rig(tmp_path / "s.db", **signature_mode(key))
    assert restarted.execute(proposal)["error_code"] == "vmga_approval_binding_mismatch"
    assert restarted.backend.operations == []


@pytest.mark.parametrize("action", KINETIC)
def test_every_kinetic_action_still_executes_once_when_approved(tmp_path, action):
    rig = Rig(tmp_path / "s.db")
    proposal = rig.propose(action, message_ids=["m1"])
    token, approval = rig.approve(proposal)
    assert approval["status"] == "APPROVED"
    assert rig.execute(proposal, token)["status"] == "SUCCESS"
    assert rig.execute(proposal, token)["error_code"] == "vmga_approval_already_used"
    assert len(rig.backend.operations) == 1


def test_signature_mode_refuses_an_approval_granted_with_hmac(tmp_path):
    rig = Rig(tmp_path / "s.db")
    proposal = rig.propose()
    token, _ = rig.approve(proposal)
    signed = Rig(tmp_path / "s.db", **signature_mode(Ed25519PrivateKey.generate()))
    assert signed.execute(proposal, token)["error_code"] == "vmga_approval_auth_mismatch"
    assert signed.backend.operations == []


def test_signature_mode_refuses_an_unsigned_record_written_into_the_state_db(tmp_path):
    mode = signature_mode(Ed25519PrivateKey.generate())
    rig = Rig(tmp_path / "s.db", **mode)
    proposal = rig.propose()
    now = datetime.now(timezone.utc)
    forged = ApprovalRecord.from_proposal(
        rig.adapter.pending_proposals[proposal["proposal_id"]], proposal["proposal_hash"], "operator_1",
        now.isoformat(), (now + timedelta(hours=1)).isoformat(), hashlib.sha256(b"guess").hexdigest()[:32],
    )
    SQLiteStateStore(str(tmp_path / "s.db")).save_approvals({proposal["proposal_id"]: forged})
    restarted = Rig(tmp_path / "s.db", **mode)
    assert restarted.execute(proposal, "guess")["status"] == "DENY"
    assert restarted.backend.operations == []


def test_approval_signed_by_a_key_since_revoked_does_not_execute(tmp_path):
    key = Ed25519PrivateKey.generate()
    rig = Rig(tmp_path / "s.db", **signature_mode(key))
    proposal = rig.propose()
    rig.sign(key, proposal)
    restarted = Rig(tmp_path / "s.db", **signature_mode(key, status="revoked"))
    assert restarted.execute(proposal)["error_code"] == "vmga_signature_key_inactive"
    assert restarted.backend.operations == []


def test_stale_second_process_cannot_reopen_a_used_approval(tmp_path):
    first = Rig(tmp_path / "s.db")
    proposal = first.propose()
    token, _ = first.approve(proposal)
    second = Rig(tmp_path / "s.db", backend=first.backend)
    assert first.execute(proposal, token)["status"] == "SUCCESS"
    second.propose(content="unrelated")  # rewrites the approvals table from stale memory
    assert second.execute(proposal, token)["error_code"] == "vmga_approval_already_used"
    assert len(first.backend.operations) == 1


@pytest.mark.parametrize("mode", ["hmac", "signature"])
def test_second_process_cannot_approve_an_executed_proposal_again(tmp_path, mode):
    key = Ed25519PrivateKey.generate()
    kwargs = signature_mode(key) if mode == "signature" else {}
    first = Rig(tmp_path / "s.db", **kwargs)
    proposal = first.propose()
    second = Rig(tmp_path / "s.db", backend=first.backend, **kwargs)

    def run(rig):
        token = ""
        if mode == "signature":
            rig.sign(key, proposal)
        else:
            token, _ = rig.approve(proposal)
        return rig.execute(proposal, token)

    assert run(first)["status"] == "SUCCESS"
    assert run(second)["status"] == "DENY"
    assert len(first.backend.operations) == 1


@pytest.mark.parametrize("tightened, code", [
    ({"denied_actions": ["send"]}, "vmga_explicit_deny"),
    ({"allowed_actions": ["read"]}, "vmga_not_allowed"),
    ({"domain_policy": {"internal_domains": ["example.org"]}}, "vmga_external_recipient_deny"),
    ({"approval_workflow": {"approver_allowlist": ["operator_2"]}}, "vmga_approver_unauthorized"),
])
def test_policy_tightened_after_approval_stops_execution(tmp_path, tightened, code):
    rig = Rig(tmp_path / "s.db")
    proposal = rig.propose()
    token, _ = rig.approve(proposal)
    restarted = Rig(tmp_path / "s.db", tightened)
    assert restarted.execute(proposal, token)["error_code"] == code
    assert restarted.backend.operations == []


def test_approval_from_an_older_version_says_a_new_proposal_is_needed(tmp_path):
    db = tmp_path / "s.db"
    rig = Rig(db)
    proposal = rig.propose("archive", message_ids=["m1"])
    token, _ = rig.approve(proposal)
    with sqlite3.connect(db) as conn:
        record = json.loads(conn.execute("SELECT payload FROM approvals").fetchone()[0])
        del record["requested_at"], record["justification"]  # fields older versions did not store
        conn.execute("UPDATE approvals SET payload = ?", (json.dumps(record),))

    upgraded = Rig(db)
    result = upgraded.execute(proposal, token)
    assert result["error_code"] == "vmga_approval_binding_mismatch"
    assert "submit a new proposal" in result["error"]
    assert upgraded.backend.operations == []


def test_edited_approval_is_not_described_as_an_old_one(tmp_path):
    db = tmp_path / "s.db"
    rig = Rig(db)
    proposal = rig.propose("archive", message_ids=["m1"])
    token, _ = rig.approve(proposal)
    with sqlite3.connect(db) as conn:
        record = json.loads(conn.execute("SELECT payload FROM approvals").fetchone()[0])
        record["message_ids"] = ["m2"]
        conn.execute("UPDATE approvals SET payload = ?", (json.dumps(record),))
    result = Rig(db).execute(proposal, token)
    assert result["error_code"] == "vmga_approval_binding_mismatch"
    assert "submit a new proposal" not in result["error"]
