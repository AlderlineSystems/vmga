"""Guards that no other test noticed when they were removed (found by mutation testing)."""

import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from boundary_helpers import BASE_RULES, FakeVesta, Rig, signature_mode
from vmga import SQLiteStateStore, VMGAGmailAdapter
from vmga.vmga_adapter import VMGAPolicy, VMGAStateStore


def edit_stored_approval(db_path, proposal, **fields):
    """Change an approval in the database, redoing its unkeyed binding hash."""
    store = SQLiteStateStore(str(db_path))
    approvals = store.load_approvals()
    record = approvals[proposal["proposal_id"]]
    for name, value in fields.items():
        setattr(record, name, value)
    record.binding_hash = record.expected_binding_hash()
    store.save_approvals(approvals)


def test_a_genuine_signature_cannot_be_moved_to_another_proposal(tmp_path):
    key, db = Ed25519PrivateKey.generate(), tmp_path / "s.db"
    rig = Rig(db, **signature_mode(key))
    harmless, wanted = rig.propose(content="lunch?"), rig.propose(content="the archive")
    rig.sign(key, harmless, nonce="nonce-for-harmless-1")
    rig.sign(key, wanted, nonce="nonce-for-wanted-22")
    signed = rig.adapter.approvals[harmless["proposal_id"]]
    edit_stored_approval(db, wanted, signature=signed.signature, signature_payload=signed.signature_payload)

    restarted = Rig(db, **signature_mode(key))
    assert restarted.execute(wanted)["error_code"] == "vmga_signature_payload_mismatch"
    assert restarted.backend.operations == []


def test_a_record_without_its_signature_does_not_execute(tmp_path):
    key, db = Ed25519PrivateKey.generate(), tmp_path / "s.db"
    rig = Rig(db, **signature_mode(key))
    proposal = rig.propose()
    rig.sign(key, proposal)
    edit_stored_approval(db, proposal, signature="")
    restarted = Rig(db, **signature_mode(key))
    assert restarted.execute(proposal)["error_code"] == "vmga_signature_evidence_missing"


@pytest.mark.parametrize("change", ["other_algorithm", "key_gone"])
def test_execution_needs_the_signing_key_to_still_be_usable(tmp_path, change):
    key, db = Ed25519PrivateKey.generate(), tmp_path / "s.db"
    rig = Rig(db, **signature_mode(key))
    proposal = rig.propose()
    rig.sign(key, proposal)
    mode = signature_mode(key)
    if change == "other_algorithm":
        mode["approval_public_keys"]["operator_1"][0]["algorithm"] = "rsa"
    else:
        mode["approval_public_keys"] = {"operator_1": []}
    restarted = Rig(db, **mode)
    assert restarted.execute(proposal)["error_code"] == "vmga_signature_key_unknown"
    assert restarted.backend.operations == []


def test_approval_rejects_unknown_keys_and_short_nonces(tmp_path):
    key = Ed25519PrivateKey.generate()
    rig = Rig(tmp_path / "s.db", **signature_mode(key))
    proposal = rig.propose()
    assert rig.sign(key, proposal, nonce="")["error_code"] == "vmga_signature_nonce_invalid"
    assert rig.sign(key, proposal, nonce="n" * 15)["error_code"] == "vmga_signature_nonce_invalid"
    known = rig.adapter.approval_public_keys
    rig.adapter.approval_public_keys = {"operator_2": known["operator_1"]}
    assert rig.sign(key, proposal)["error_code"] == "vmga_signature_key_unknown"
    rig.adapter.approval_public_keys = known
    assert rig.sign(key, proposal, nonce="n" * 16)["status"] == "APPROVED"


def test_database_edit_under_a_running_broker_is_not_executed(tmp_path):
    rig = Rig(tmp_path / "s.db")
    proposal = rig.propose()
    token, _ = rig.approve(proposal)
    edit_stored_approval(tmp_path / "s.db", proposal, recipients=["x@outside.invalid"])
    assert rig.execute(proposal, token)["error_code"] == "vmga_approval_binding_mismatch"
    assert rig.backend.operations == []


def test_approval_deleted_from_the_database_is_not_executed(tmp_path):
    rig = Rig(tmp_path / "s.db")
    proposal = rig.propose()
    token, _ = rig.approve(proposal)
    with sqlite3.connect(tmp_path / "s.db") as conn:
        conn.execute("DELETE FROM approvals")
    assert rig.execute(proposal, token)["error_code"] == "vmga_approval_not_found"
    assert rig.backend.operations == []


def test_json_store_does_not_execute_when_consumption_cannot_be_saved(tmp_path, monkeypatch):
    store = VMGAStateStore(str(tmp_path))
    adapter = VMGAGmailAdapter(FakeVesta(), "test", BASE_RULES, state_store=store, approval_secret="s")
    proposal = adapter.propose_action("archive", "agent_1", message_ids=["m1"])
    ids = proposal["proposal_id"], proposal["proposal_hash"]
    token = adapter.compute_approval_token(*ids, "operator_1")
    adapter.approve_proposal(ids[0], "operator_1", token)

    def disk_full(*_args):
        raise OSError("disk full")

    monkeypatch.setattr(store, "save_approvals", disk_full)
    ran = []
    result = adapter.execute_approved(*ids, token, ran.append)
    assert (result["error_code"], ran) == ("vmga_state_persist_failed", [])


def test_draft_length_limit_is_inclusive(tmp_path):
    rig = Rig(tmp_path / "s.db", {"draft_policy": {"max_length": 5}})
    assert rig.propose("create_draft", content="12345")["status"] == "REVIEW_REQUIRED"
    assert rig.propose("create_draft", content="123456")["rule_id"] == "vmga_draft_length_exceeded"


@pytest.mark.parametrize("rules", [
    ["send"],
    {"allowed_actions": [1]},
    {"denied_actions": [None]},
    {"high_risk_indicators": [1]},
    {"high_risk_indicators": ["external_recipent"]},
])
def test_malformed_policy_lists_are_reported_as_policy_errors(rules):
    with pytest.raises(ValueError):
        VMGAPolicy.validate_rules(rules)


@pytest.mark.parametrize("action", ["create_draft", "send", "forward", "archive", "delete", "apply_label", "move"])
def test_a_policy_that_says_nothing_still_requires_approval(tmp_path, action):
    result = Rig(tmp_path / "s.db").propose(action, message_ids=["m1"])
    assert result["rule_id"] == "vmga_kinetic_approval_required"


@pytest.mark.parametrize("action, fields, rule", [
    ("send", {"recipients": ["x@outside.invalid"]}, "vmga_external_recipient_deny"),
    ("create_draft", {"recipients": ["x@outside.invalid"]}, "vmga_draft_external_recipient_deny"),
    ("create_draft", {"justification": ""}, "vmga_draft_justification_required"),
    ("send", {"content": "my password"}, "vmga_baseline_credential_deny"),
    ("send", {"content": "backup code 1234"}, "vmga_baseline_mfa_deny"),
    ("send", {"content": "invoice attached"}, "vmga_baseline_financial_deny"),
    ("send", {"recipients": [f"u{i}@example.com" for i in range(11)]}, "vmga_baseline_bulk_deny"),
])
def test_a_policy_that_says_nothing_still_applies_the_baseline(tmp_path, action, fields, rule):
    assert Rig(tmp_path / "s.db").propose(action, **fields)["rule_id"] == rule
