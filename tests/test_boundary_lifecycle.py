"""Lockdown, ledger failure and proposal expiry must fail closed."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from boundary_helpers import BASE_RULES, FakeVesta, Rig
from vmga import VMGAGmailAdapter
from vmga.cli import operator_main
from vmga.vmga_adapter import VMGAStateStore


def test_lockdown_suspends_queued_approvals_and_executions(tmp_path):
    rig = Rig(tmp_path / "s.db", {"denied_actions": ["delete"], "lockdown_threshold": 2})
    approved, waiting = rig.propose(), rig.propose(content="second")
    token, _ = rig.approve(approved)
    for _ in range(2):
        rig.propose("delete")
    assert rig.adapter.lockdown_active

    assert rig.execute(approved, token)["error_code"] == "vmga_lockdown_active"
    assert rig.approve(waiting)[1]["error_code"] == "vmga_lockdown_active"
    assert rig.backend.operations == []

    rig.adapter.reset_lockdown("admin")
    assert rig.execute(approved, token)["status"] == "SUCCESS"


def test_lockdown_is_shared_between_processes_until_an_operator_resets_it(tmp_path):
    rules = {"denied_actions": ["delete"], "lockdown_threshold": 1}
    first, second = Rig(tmp_path / "s.db", rules), Rig(tmp_path / "s.db", rules)
    proposal = second.propose()
    token, _ = second.approve(proposal)
    first.propose("delete")
    assert second.broker.health()["status"] == "lockdown"
    assert second.propose()["error_code"] == "vmga_lockdown_active"
    assert second.execute(proposal, token)["error_code"] == "vmga_lockdown_active"
    second.adapter._save_state()  # a stale "not locked" must not lift it
    assert Rig(tmp_path / "s.db", rules).adapter.lockdown_active
    first.adapter.reset_lockdown("admin")
    assert second.execute(proposal, token)["status"] == "SUCCESS"


def test_ledger_failure_on_proposal_locks_down_across_restart(tmp_path):
    rig = Rig(tmp_path / "s.db")
    rig.ledger.fail = True
    assert rig.propose()["status"] == "LOCKDOWN"
    restarted = Rig(tmp_path / "s.db")
    assert restarted.adapter.lockdown_active
    assert restarted.adapter.pending_proposals == {}


def test_ledger_failure_on_approval_leaves_no_usable_approval_after_restart(tmp_path):
    rig = Rig(tmp_path / "s.db")
    proposal = rig.propose()
    rig.ledger.fail = True
    token, approval = rig.approve(proposal)
    assert approval["status"] == "LOCKDOWN"

    restarted = Rig(tmp_path / "s.db")
    assert restarted.adapter.lockdown_active
    restarted.adapter.reset_lockdown("admin")
    assert restarted.execute(proposal, token)["error_code"] == "vmga_approval_not_found"
    assert restarted.backend.operations == []


def test_half_saved_approval_is_rolled_back_in_the_database(tmp_path, monkeypatch):
    rig = Rig(tmp_path / "s.db")
    proposal = rig.propose()
    store, real, calls = rig.adapter.state_store, rig.adapter.state_store.save_lockdown_state, []

    def fail_once(*args):
        calls.append(args)
        if len(calls) == 1:
            raise OSError("disk full")
        return real(*args)

    monkeypatch.setattr(store, "save_lockdown_state", fail_once)
    token, approval = rig.approve(proposal)
    assert approval["error_code"] == "vmga_state_persist_failed"
    assert Rig(tmp_path / "s.db").execute(proposal, token)["error_code"] == "vmga_approval_not_found"


def test_nothing_executes_when_the_ledger_cannot_record_it(tmp_path):
    rig = Rig(tmp_path / "s.db")
    proposal = rig.propose()
    token, _ = rig.approve(proposal)
    rig.ledger.fail = True
    assert rig.execute(proposal, token)["error_code"] == "vmga_ledger_failure_lockdown"
    assert rig.backend.operations == []
    assert Rig(tmp_path / "s.db").adapter.lockdown_active


def test_ledger_failure_after_the_side_effect_is_reported_and_locks_down(tmp_path):
    rig = Rig(tmp_path / "s.db")
    proposal = rig.propose()
    token, _ = rig.approve(proposal)
    real = rig.backend.execute

    def execute_then_lose_disk(action, payload):
        rig.ledger.fail = True
        return real(action, payload)

    rig.backend.execute = execute_then_lose_disk
    result = rig.execute(proposal, token)
    assert (result["status"], result["evidence_error"]) == ("SUCCESS", "vmga_ledger_write_failed")
    assert Rig(tmp_path / "s.db").adapter.lockdown_active


def test_ledger_failure_is_tolerated_only_when_policy_says_so(tmp_path):
    rig = Rig(tmp_path / "s.db", {"ledger_required_for_kinetic": False})
    proposal = rig.propose()
    token, _ = rig.approve(proposal)
    rig.ledger.fail = True
    assert rig.execute(proposal, token)["status"] == "SUCCESS"
    assert not rig.adapter.lockdown_active


@pytest.mark.parametrize("stage", ["approval", "execution"])
def test_refused_authorization_leaves_evidence_without_the_token(tmp_path, stage):
    rig = Rig(tmp_path / "s.db")
    proposal = rig.propose()
    if stage == "approval":
        rig.adapter.approve_proposal(proposal["proposal_id"], "operator_1", "forged-token")
    else:
        rig.approve(proposal)
        rig.execute(proposal, "forged-token")
    (event,) = rig.events("vmga_authorization_denied")
    assert (event["stage"], event["proposal_id"]) == (stage, proposal["proposal_id"])
    assert event["error_code"] in {"vmga_approval_token_invalid", "vmga_approval_token_mismatch"}
    assert "forged-token" not in str(rig.ledger.events)


def age(rig, proposal, seconds):
    """Backdate a pending proposal and return its refreshed hash."""
    from dataclasses import replace

    pending = rig.adapter.pending_proposals
    old = (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat()
    pending[proposal["proposal_id"]] = replace(pending[proposal["proposal_id"]], requested_at=old)
    return {**proposal, "proposal_hash": pending[proposal["proposal_id"]].compute_hash()}


def test_expired_proposal_cannot_be_approved(tmp_path):
    rig = Rig(tmp_path / "s.db", {"proposal_ttl_seconds": 60})
    fresh = age(rig, rig.propose(), 50)
    stale = age(rig, rig.propose(content="old"), 61)
    assert rig.approve(stale)[1]["error_code"] == "vmga_proposal_not_found"
    assert stale["proposal_id"] not in rig.adapter.pending_proposals
    assert rig.approve(fresh)[1]["status"] == "APPROVED"


def test_sqlite_store_drops_expired_proposals_on_load(tmp_path):
    rules = {"proposal_ttl_seconds": 60}
    rig = Rig(tmp_path / "s.db", rules)
    kept, dropped = age(rig, rig.propose(), 50), age(rig, rig.propose(content="old"), 61)
    rig.adapter.state_store.save_pending_proposals(rig.adapter.pending_proposals, 10_000)
    assert set(Rig(tmp_path / "s.db", rules).adapter.pending_proposals) == {kept["proposal_id"]}
    assert dropped["proposal_id"] != kept["proposal_id"]


def fail_first_lockdown_write(rig, monkeypatch):
    """Interrupt one state save after the proposal row is already stored."""
    store, calls = rig.adapter.state_store, []
    real = store.save_lockdown_state

    def fail_once(*args):
        calls.append(args)
        if len(calls) == 1:
            raise OSError("disk full")
        return real(*args)

    monkeypatch.setattr(store, "save_lockdown_state", fail_once)
    return store


def test_denied_proposal_is_not_left_pending_after_an_interrupted_save(tmp_path, monkeypatch):
    rig = Rig(tmp_path / "s.db")
    fail_first_lockdown_write(rig, monkeypatch)
    result = rig.propose("archive", message_ids=["m1"])
    assert (result["status"], result["error_code"]) == ("DENY", "vmga_state_persist_failed")
    assert rig.adapter.pending_proposals == {}
    restarted = Rig(tmp_path / "s.db")
    assert restarted.adapter.pending_proposals == {}
    assert not restarted.adapter.is_locked_down()


@pytest.mark.parametrize("stage", ["proposal", "approval"])
def test_lockdown_when_an_interrupted_save_cannot_be_undone(tmp_path, monkeypatch, stage):
    rig = Rig(tmp_path / "s.db")
    proposal = rig.propose() if stage == "approval" else None
    store = fail_first_lockdown_write(rig, monkeypatch)

    def disk_full(_proposal_id):
        raise OSError("disk full")

    monkeypatch.setattr(store, "discard_proposal", disk_full)
    result = rig.approve(proposal)[1] if stage == "approval" else rig.propose()
    assert result["error_code"] == "vmga_state_persist_failed"
    assert Rig(tmp_path / "s.db").adapter.is_locked_down()


def test_a_reset_holds_for_a_process_that_started_during_lockdown(tmp_path):
    rules = {"denied_actions": ["delete"], "lockdown_threshold": 1}
    first = Rig(tmp_path / "s.db", rules)
    first.propose("delete")
    second = Rig(tmp_path / "s.db", rules)
    assert second.adapter.is_locked_down()
    first.adapter.reset_lockdown("admin")
    assert not second.adapter.is_locked_down()
    second.adapter._save_state()  # must not bring the old lockdown back
    assert not first.adapter.is_locked_down()
    second.propose("delete")  # but a new one still counts for everybody
    assert first.adapter.is_locked_down()


def test_a_lockdown_that_could_not_be_saved_is_kept_and_saved_later(tmp_path, monkeypatch):
    rig = Rig(tmp_path / "s.db", {"denied_actions": ["delete"], "lockdown_threshold": 1})

    def disk_full(*_args):
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(rig.adapter.state_store, "save_lockdown_state", disk_full)
        assert rig.propose("delete")["status"] == "LOCKDOWN"
    assert rig.adapter.is_locked_down()
    assert not Rig(tmp_path / "s.db").adapter.is_locked_down()
    rig.adapter._save_state()
    assert Rig(tmp_path / "s.db").adapter.is_locked_down()


def test_denials_still_count_towards_lockdown_after_a_restart(tmp_path):
    rules = {"denied_actions": ["delete"], "lockdown_threshold": 3}
    assert [Rig(tmp_path / "s.db", rules).propose("delete")["status"] for _ in range(3)] == ["DENY", "DENY", "LOCKDOWN"]


@pytest.mark.parametrize("fail_closed", [True, False])
def test_json_lockdown_reset_and_damage_while_running(tmp_path, fail_closed):
    adapter = VMGAGmailAdapter(
        FakeVesta(), "test", {**BASE_RULES, "denied_actions": ["delete"], "lockdown_threshold": 1},
        state_store=VMGAStateStore(str(tmp_path)), approval_secret="s", fail_closed_on_corrupted_state=fail_closed,
    )
    adapter.propose_action("delete", "a")
    adapter._save_state()
    assert adapter.is_locked_down()
    adapter.reset_lockdown("admin")
    assert not adapter.is_locked_down()
    (tmp_path / "lockdown_state.json").write_text("{}")
    assert adapter.is_locked_down() is fail_closed


@pytest.mark.parametrize("ttl_hours, age_hours, expired", [(1, 2, True), (48, 25, False)])
def test_operator_sees_every_stored_proposal_with_its_expiry(tmp_path, capsys, ttl_hours, age_hours, expired):
    rig = Rig(tmp_path / "s.db")
    proposal = age(rig, rig.propose(), age_hours * 3600)
    rig.adapter.state_store.save_pending_proposals(rig.adapter.pending_proposals, 10 ** 6)
    policy = tmp_path / "policy.yaml"
    policy.write_text(f"proposal_ttl_seconds: {ttl_hours * 3600}\n")

    def operator(*command):
        assert operator_main(["--state-db", str(tmp_path / "s.db"), "--json", *command]) == 0
        return json.loads(capsys.readouterr().out)

    (listed,) = operator("list", "--policy", str(policy))
    shown = operator("show", proposal["proposal_id"], "--policy", str(policy))
    assert listed["proposal_id"] == shown["proposal_id"] == proposal["proposal_id"]
    assert listed["expired"] is shown["expired"] is expired
    (unknown,) = operator("list")  # without the broker's policy, do not guess
    assert unknown["expired"] is None


def test_operator_reports_an_unusable_policy_file(tmp_path, capsys):
    (tmp_path / "policy.yaml").write_text("proposal_ttl_seconds: soon\n")
    args = ["--state-db", str(tmp_path / "s.db"), "list", "--policy", str(tmp_path / "policy.yaml")]
    assert operator_main(args) == 2
    assert "proposal_ttl_seconds" in capsys.readouterr().err


def test_operator_list_does_not_hide_a_proposal_the_broker_still_accepts(tmp_path, capsys):
    rules = {"proposal_ttl_seconds": 48 * 3600}
    rig = Rig(tmp_path / "s.db", rules)
    proposal = age(rig, rig.propose(), 25 * 3600)
    rig.adapter._save_state()
    assert set(Rig(tmp_path / "s.db", rules).adapter.pending_proposals) == {proposal["proposal_id"]}
    assert operator_main(["--state-db", str(tmp_path / "s.db"), "--json", "list"]) == 0
    assert [row["proposal_id"] for row in json.loads(capsys.readouterr().out)] == [proposal["proposal_id"]]
