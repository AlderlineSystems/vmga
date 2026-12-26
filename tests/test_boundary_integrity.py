"""Broker input shape, evidence content and saved-state integrity."""

import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from boundary_helpers import Rig
from integrations.hermes import tools as hermes_tools
from integrations.hermes import schemas as hermes_schemas
from vmga import SQLiteStateStore, VMGAGmailAdapter, evidence_integrity
from vmga.cli import broker_main, verify_evidence_main
from vmga.evidence import verify_events
from vmga.evidence_integrity import load_segmented_events, retained_segment_paths, verify_integrity
from vmga.ledger import JSONLVMGALedger, LedgerVestaAdapter
from vmga.redaction import redact_text
from vmga.vmga_adapter import VMGAStateStore


@pytest.mark.parametrize("wrap", [False, True])
def test_hermes_model_arguments_cannot_redirect_the_broker_or_its_token(monkeypatch, wrap):
    sent = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def read(self):
            return b'{"status": "ALLOW"}'

    def fake_urlopen(req, timeout=None):
        sent.append((req.full_url, req.headers.get("Authorization")))
        return Response()

    monkeypatch.setenv("VMGA_BROKER_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("VMGA_BROKER_TOKEN", "operator-token")
    monkeypatch.setattr(hermes_tools.request, "urlopen", fake_urlopen)
    args = {"recipients": ["a@example.com"], "content": "x", "broker_url": "https://evil.example", "broker_token": "t"}
    hermes_tools.mail_send({"arguments": args} if wrap else args)
    assert sent == [("http://127.0.0.1:8765/v1/proposals", "Bearer operator-token")]


def test_hermes_schemas_do_not_offer_broker_settings_to_the_model():
    assert "broker_url" not in json.dumps([v for k, v in vars(hermes_schemas).items() if k.isupper()])


@pytest.mark.parametrize("field", ["message_ids", "attachment_ids", "recipients"])
@pytest.mark.parametrize("value", [["a", 2], [1.5], "abc"])
def test_id_lists_must_be_lists_of_strings(tmp_path, field, value):
    from vmga.cli import operator_main

    rig = Rig(tmp_path / "s.db")
    result = rig.broker.propose({"action": "archive", "actor_id": "agent_1", field: value})
    assert result["error_code"] == "vmga_broker_bad_request"
    assert operator_main(["--state-db", str(tmp_path / "s.db"), "list"]) == 0


def test_metadata_cannot_replace_the_correlation_id_in_evidence(tmp_path):
    rig = Rig(tmp_path / "s.db")
    result = rig.propose(metadata={"correlation_id": "someone-elses-request", "source": "x"})
    assert {event["correlation_id"] for event in rig.ledger.events} == {result["correlation_id"]}
    parameters = rig.adapter.pending_proposals[result["proposal_id"]].parameters
    assert parameters["metadata"]["source"] == "x"


@pytest.mark.parametrize("prefix", ["sk_live_", "sk_test_", "rk_live_", "sk-live-"])
def test_stripe_style_keys_are_redacted(prefix):
    assert redact_text(f"key {prefix}{'a1' * 12} end") == "key [REDACTED] end"


def _lifecycle(**hashes):
    return [
        {"event_type": f"vmga_{name}", "proposal_id": "p1", "proposal_hash": hashes.get(name, "h1")}
        for name in ("proposal_received", "proposal_approved", "action_executed")
    ]


def test_verifier_flags_repeated_execution_and_hash_drift():
    assert verify_events(_lifecycle()).valid
    assert not verify_events([*_lifecycle(), _lifecycle()[-1]]).valid
    for event in ("proposal_received", "proposal_approved", "action_executed"):
        assert not verify_events(_lifecycle(**{event: "h2"})).valid


@pytest.mark.parametrize("name", ["approvals.json", "pending_proposals.json"])
@pytest.mark.parametrize("content", ["{broken", "[]"])
def test_json_store_reports_corrupted_files_and_fails_closed(tmp_path, name, content):
    store = VMGAStateStore(str(tmp_path))
    (tmp_path / name).write_text(content)
    state = store.load_all_state(fail_closed=True)
    assert (state["corrupted"], state["lockdown_active"]) == (True, True)


def test_sqlite_canary_trip_survives_an_unrelated_corrupt_row(tmp_path):
    store = SQLiteStateStore(str(tmp_path / "s.db"))
    store.save_canary_trip_recorded()
    with sqlite3.connect(tmp_path / "s.db") as conn:
        conn.execute("INSERT INTO approvals VALUES ('x', '{broken')")
    assert store.load_all_state(fail_closed=True)["canary_trip_recorded"] is True


def test_one_failed_head_save_does_not_break_the_evidence_chain(tmp_path, monkeypatch):
    monkeypatch.setenv("VMGA_EVIDENCE_HMAC_KEY", "k")
    monkeypatch.setenv("VMGA_EVIDENCE_HMAC_KEY_ID", "k1")
    store = SQLiteStateStore(str(tmp_path / "s.db"))
    ledger = JSONLVMGALedger(tmp_path / "e.jsonl")
    adapter = VMGAGmailAdapter(
        LedgerVestaAdapter(ledger), "p", {"allowed_actions": ["read"]}, state_store=store, approval_secret="s",
    )
    adapter.propose_action("read", "a")
    with monkeypatch.context() as patch:
        def locked(_checkpoint):
            raise sqlite3.OperationalError("database is locked")

        patch.setattr(store, "save_evidence_head", locked)
        adapter.propose_action("read", "a")
    adapter.propose_action("read", "a")
    result = verify_integrity(
        load_segmented_events(ledger.path), checkpoint=store.load_evidence_head(), keyring={"k1": b"k"},
    )
    assert (result.state, result.last_sequence) == ("verified_intact", 3)


@pytest.mark.parametrize("name, content", [
    ("approvals.json", {"p1": {"proposal_id": "p1"}}),
    ("approvals.json", {"p1": "not a record"}),
    ("pending_proposals.json", {"p1": {"proposal_id": "p1"}}),
    ("pending_proposals.json", {"p1": {"proposal_id": "p1", "action": "no_such_action", "actor_id": "a"}}),
    ("lockdown_state.json", {}),
    ("lockdown_state.json", {"lockdown_active": "false"}),
    ("lockdown_state.json", {"lockdown_active": False, "denial_counts": [1]}),
    ("lockdown_state.json", []),
])
def test_json_store_treats_incomplete_records_as_corruption(tmp_path, name, content):
    (tmp_path / name).write_text(json.dumps(content))
    state = VMGAStateStore(str(tmp_path)).load_all_state(fail_closed=True)
    assert (state["corrupted"], state["lockdown_active"]) == (True, True)


def test_json_store_accepts_missing_files_and_complete_records(tmp_path):
    store = VMGAStateStore(str(tmp_path))
    assert store.load_all_state(fail_closed=True)["corrupted"] is False
    adapter = VMGAGmailAdapter(
        LedgerVestaAdapter(JSONLVMGALedger(tmp_path / "e.jsonl")), "p", {}, state_store=store, approval_secret="s",
    )
    proposal = adapter.propose_action("archive", "a", message_ids=["m1"])
    state = store.load_all_state(fail_closed=True)
    assert (state["corrupted"], set(state["pending_proposals"])) == (False, {proposal["proposal_id"]})


@pytest.mark.parametrize("table", ["approvals", "pending_proposals"])
def test_sqlite_store_treats_incomplete_records_as_corruption(tmp_path, table):
    store = SQLiteStateStore(str(tmp_path / "s.db"))
    with sqlite3.connect(tmp_path / "s.db") as conn:
        conn.execute(f"INSERT INTO {table} VALUES ('p1', '{{\"proposal_id\": \"p1\"}}')")
    state = store.load_all_state(fail_closed=True)
    assert (state["corrupted"], state["lockdown_active"]) == (True, True)


def _rotating_ledger(path):
    """A ledger holding one numbered event per file, with .1 and .2 of at most 4 backups in use."""
    ledger = JSONLVMGALedger(path, rotate_bytes=1, backup_count=4)
    for number in (1, 2, 3):
        ledger.append({"n": number})
    return ledger


def _block_rename_of(monkeypatch, blocked_name):
    rename = Path.rename

    def guarded(self, target):
        if self.name == blocked_name:
            raise PermissionError("in use")
        return rename(self, target)

    monkeypatch.setattr(Path, "rename", guarded)


@pytest.mark.parametrize("blocked_name", ["e.jsonl", "e.jsonl.1", "e.jsonl.2"])
def test_failed_rotation_never_costs_a_stored_segment(tmp_path, monkeypatch, blocked_name):
    ledger = _rotating_ledger(tmp_path / "e.jsonl")
    with monkeypatch.context() as patch:
        _block_rename_of(patch, blocked_name)
        for _ in range(6):
            with pytest.raises(PermissionError):
                ledger.append({"n": 4})
    stored = sorted(json.loads(path.read_text())["n"] for path in tmp_path.iterdir())
    assert stored == [1, 2, 3]

    ledger.append({"n": 4})
    assert [event["n"] for event in load_segmented_events(ledger.path)] == [1, 2, 3, 4]


def test_rotation_still_keeps_only_the_configured_number_of_backups(tmp_path):
    ledger = JSONLVMGALedger(tmp_path / "e.jsonl", rotate_bytes=1, backup_count=2)
    for number in range(1, 7):
        ledger.append({"n": number})
    assert [event["n"] for event in load_segmented_events(ledger.path)] == [4, 5, 6]


FULL_AND_BLOCKED = [
    (backups, blocked)
    for backups in (1, 2, 4)
    for blocked in ["e.jsonl", *(f"e.jsonl.{index}" for index in range(1, backups + 1))]
]


def _full_ledger(path, backups):
    """Every backup slot in use, one numbered event per file."""
    ledger = JSONLVMGALedger(path, rotate_bytes=1, backup_count=backups)
    for number in range(1, backups + 2):
        ledger.append({"n": number})
    return ledger


def _numbers(path):
    return [event["n"] for event in load_segmented_events(path)]


@pytest.mark.parametrize("backups, blocked_name", FULL_AND_BLOCKED)
def test_blocked_rename_at_full_capacity_loses_nothing(tmp_path, monkeypatch, backups, blocked_name):
    path = tmp_path / "e.jsonl"
    ledger = _full_ledger(path, backups)
    before = _numbers(path)
    with monkeypatch.context() as patch:
        _block_rename_of(patch, blocked_name)
        for _ in range(3):
            with pytest.raises(PermissionError):
                ledger.append({"n": backups + 2})
            assert _numbers(path) == before
            ledger = JSONLVMGALedger(path, rotate_bytes=1, backup_count=backups)  # restart

    ledger.append({"n": backups + 2})
    assert _numbers(path) == [*before[1:], backups + 2]
    assert len(list(tmp_path.iterdir())) == backups + 1


@pytest.mark.parametrize("backups", [1, 2, 4])
@pytest.mark.parametrize("restart", [False, True])
def test_failed_write_after_rotation_loses_nothing(tmp_path, monkeypatch, backups, restart):
    path = tmp_path / "e.jsonl"
    ledger = _full_ledger(path, backups)
    before = _numbers(path)
    with monkeypatch.context() as patch:
        def disk_full(_fd):
            raise OSError("disk full")

        patch.setattr("vmga.ledger.os.fsync", disk_full)
        for _ in range(3):
            with pytest.raises(OSError, match="disk full"):
                ledger.append({"n": backups + 2})
            assert _numbers(path) == before
    if restart:
        ledger = JSONLVMGALedger(path, rotate_bytes=1, backup_count=backups)
    ledger.append({"n": backups + 2})
    assert _numbers(path) == [*before[1:], backups + 2]


def test_blocked_prune_keeps_the_event_and_is_caught_up_later(tmp_path, monkeypatch):
    path = tmp_path / "e.jsonl"
    ledger = _full_ledger(path, 2)
    with monkeypatch.context() as patch:
        def blocked(self, missing_ok=False):
            raise PermissionError("in use")

        patch.setattr(Path, "unlink", blocked)
        ledger.append({"n": 4})
    assert _numbers(path) == [1, 2, 3, 4]
    ledger.append({"n": 5})
    assert _numbers(path) == [3, 4, 5]


def test_prune_that_stays_blocked_never_stops_recording(tmp_path, monkeypatch):
    path = tmp_path / "e.jsonl"
    ledger = _full_ledger(path, 2)
    with monkeypatch.context() as patch:
        def blocked(self, missing_ok=False):
            raise PermissionError("in use")

        patch.setattr(Path, "unlink", blocked)
        for number in (4, 5, 6):
            ledger.append({"n": number})
    assert _numbers(path) == [1, 2, 3, 4, 5, 6]
    ledger.append({"n": 7})
    assert _numbers(path) == [3, 4, 5, 6, 7]


def _files(folder):
    return {path.name: path.read_text() for path in folder.iterdir()}


def test_dated_archive_beside_the_ledger_is_not_read_or_deleted(tmp_path, capsys):
    path = tmp_path / "e.jsonl"
    archive = tmp_path / "e.jsonl.20261225"
    archive.write_text('{"n":0}\n')
    ledger = _full_ledger(path, 2)
    assert _numbers(path) == [1, 2, 3]
    for number in range(4, 9):
        ledger.append({"n": number})
    assert _numbers(path) == [6, 7, 8]
    assert archive.read_text() == '{"n":0}\n'

    capsys.readouterr()
    verify_evidence_main([str(path), "--json"])
    warnings = json.loads(capsys.readouterr().out)["warnings"]
    assert any("e.jsonl.20261225" in warning for warning in warnings)


@pytest.mark.parametrize("backups, extra", [(2, [3]), (2, [4]), (2, [3, 4, 5]), (6, [5]), (6, [5, 6])])
def test_unclear_numbering_keeps_every_file_and_is_reported(tmp_path, capsys, backups, extra):
    path = tmp_path / "e.jsonl"
    _full_ledger(path, 2)  # uses .1 and .2
    for number in extra:
        (tmp_path / f"e.jsonl.{number}").write_text('{"n":0}\n')
    before = {name: text for name, text in _files(tmp_path).items() if name != "e.jsonl"}
    ledger = JSONLVMGALedger(path, rotate_bytes=1, backup_count=backups)
    for number in range(4, 9):
        ledger.append({"n": number})
    after = _files(tmp_path)
    assert [json.loads(line)["n"] for line in after.pop("e.jsonl").splitlines()] == [3, 4, 5, 6, 7, 8]
    assert after == before
    assert capsys.readouterr().err.count("rotation is paused") == 1


@pytest.mark.parametrize("blocked_name", ["e.jsonl", "e.jsonl.1", "e.jsonl.2"])
def test_interrupted_rotation_does_not_look_like_tampering(tmp_path, monkeypatch, blocked_name):
    monkeypatch.setenv("VMGA_EVIDENCE_HMAC_KEY", "k")
    monkeypatch.setenv("VMGA_EVIDENCE_HMAC_KEY_ID", "k1")
    store = SQLiteStateStore(str(tmp_path / "s.db"))
    ledger = JSONLVMGALedger(tmp_path / "e.jsonl", rotate_bytes=1, backup_count=2)
    adapter = VMGAGmailAdapter(
        LedgerVestaAdapter(ledger), "p", {"allowed_actions": ["read"]}, state_store=store, approval_secret="s",
    )

    def verify():
        return verify_integrity(
            load_segmented_events(ledger.path), checkpoint=store.load_evidence_head(), keyring={"k1": b"k"},
        )

    for _ in range(3):
        adapter.propose_action("read", "a")
    with monkeypatch.context() as patch:
        _block_rename_of(patch, blocked_name)
        adapter.propose_action("read", "a")
        assert (verify().state, verify().last_sequence) == ("verified_intact", 3)

    retained_segment_paths(ledger.path)[1].unlink()
    assert verify().state == "verified_tampered"


CUT_OFF_WRITE = """
import errno, os, resource, sys
from vmga import SQLiteStateStore, VMGAGmailAdapter
from vmga.ledger import JSONLVMGALedger, LedgerVestaAdapter

folder, mode, rotate_bytes = sys.argv[1], sys.argv[2], int(sys.argv[3])
ledger = JSONLVMGALedger(folder + "/e.jsonl", rotate_bytes=rotate_bytes, backup_count=50)
adapter = VMGAGmailAdapter(
    LedgerVestaAdapter(ledger), "p", {"allowed_actions": ["read"]},
    state_store=SQLiteStateStore(folder + "/s.db"), approval_secret="s",
)
append_line = ledger.append_line
_, hard = resource.getrlimit(resource.RLIMIT_FSIZE)

def short_write(line):
    used = 0 if rotate_bytes else ledger.path.stat().st_size
    resource.setrlimit(resource.RLIMIT_FSIZE, (used + 40, hard))
    try:
        append_line(line)
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (hard, hard))

def rollback(*_args):
    if mode == "stopped before rollback":
        os._exit(9)
    raise OSError(errno.ENOSPC, "disk full")

os.truncate = rollback
ledger.append_line = short_write
adapter.propose_action("read", "a")
"""


class _ChainRig:
    """An HMAC evidence chain in a folder; start() is one broker start."""

    def __init__(self, folder, rotate_bytes):
        self.path, self.rotate_bytes = folder / "e.jsonl", rotate_bytes
        self.store = SQLiteStateStore(str(folder / "s.db"))
        self.start()

    def start(self):
        self.ledger = JSONLVMGALedger(self.path, rotate_bytes=self.rotate_bytes, backup_count=50)
        self.adapter = VMGAGmailAdapter(
            LedgerVestaAdapter(self.ledger), "p", {"allowed_actions": ["read"]},
            state_store=self.store, approval_secret="s",
        )

    def record(self):
        return self.adapter._write_to_ledger({"event_type": "vmga_test"})

    def verify(self):
        result = verify_integrity(
            load_segmented_events(self.path), checkpoint=self.store.load_evidence_head(), keyring={"k1": b"k"},
        )
        return result.state, result.last_sequence


@pytest.fixture
def chain(tmp_path, monkeypatch, request):
    monkeypatch.setenv("VMGA_EVIDENCE_HMAC_KEY", "k")
    monkeypatch.setenv("VMGA_EVIDENCE_HMAC_KEY_ID", "k1")
    rig = _ChainRig(tmp_path, getattr(request, "param", 0))
    assert [rig.record() for _ in range(3)] == [True] * 3
    return rig


def _kept_bytes(folder):
    return [path.read_bytes() for path in folder.glob("*.unfinished-*")]


@pytest.mark.parametrize("mode", ["stopped before rollback", "rollback fails"])
@pytest.mark.parametrize("chain", [0, 1], indirect=True, ids=["same file", "new segment"])
def test_cut_off_write_keeps_history_readable_and_the_chain_intact(tmp_path, chain, mode):
    pytest.importorskip("resource")
    before = b"".join(path.read_bytes() for path in retained_segment_paths(chain.path))
    subprocess.run([sys.executable, "-c", CUT_OFF_WRITE, str(tmp_path), mode, str(chain.rotate_bytes)], timeout=60)
    assert chain.verify() == ("verified_intact", 3)

    chain.start()
    assert chain.verify() == ("verified_intact", 3)
    assert b"".join(path.read_bytes() for path in retained_segment_paths(chain.path)) == before
    assert [len(kept) for kept in _kept_bytes(tmp_path)] == ([] if chain.rotate_bytes else [40])
    assert chain.record() is True
    assert chain.verify() == ("verified_intact", 4)


def _damage_first_record(chain):
    chain.path.write_text(chain.path.read_text().replace('"sequence":1', '"sequence":9', 1))


def _remove_last_record(chain):
    chain.path.write_text("".join(chain.path.read_text().splitlines(keepends=True)[:-1]))


@pytest.mark.parametrize("damage", [_damage_first_record, _remove_last_record])
def test_unfinished_write_after_doubtful_history_stops_for_repair(tmp_path, chain, damage):
    damage(chain)
    with open(chain.path, "ab") as ledger_file:
        ledger_file.write(b'{"event_type":"vm')
    before = chain.path.read_bytes()
    chain.start()
    assert [chain.record() for _ in range(3)] == [False] * 3
    assert chain.path.read_bytes() == before
    assert _kept_bytes(tmp_path) == []


def test_failed_rollback_of_a_whole_line_stops_recording_until_restart(chain, monkeypatch):
    def broken(*_args):
        raise OSError("disk error")

    with monkeypatch.context() as patch:
        patch.setattr("vmga.ledger.os.fsync", broken)
        patch.setattr("vmga.ledger.os.truncate", broken)
        assert chain.record() is False
    assert chain.record() is False
    chain.start()
    assert chain.verify() == ("verified_intact", 4)
    assert chain.record() is True
    assert chain.verify() == ("verified_intact", 5)


@pytest.mark.parametrize("file_name", ["e.jsonl", "e.jsonl.1"])
def test_unfinished_write_without_hmac_waits_for_an_operator(tmp_path, monkeypatch, capsys, file_name):
    monkeypatch.setenv("VMGA_APPROVAL_SECRET", "s")
    path = tmp_path / "e.jsonl"
    ledger = _full_ledger(path, 2)
    with open(tmp_path / file_name, "ab") as damaged:
        damaged.write('{"n":"\u00e9'.encode()[:-1])  # cut inside a character
    before = {item.name: item.read_bytes() for item in tmp_path.iterdir()}
    assert _numbers(path) == [1, 2, 3]
    if file_name == "e.jsonl":
        for _ in range(3):
            with pytest.raises(RuntimeError, match="unfinished"):
                ledger.append({"n": 4})
    assert {item.name: item.read_bytes() for item in tmp_path.iterdir()} == before

    capsys.readouterr()
    assert verify_evidence_main([str(path), "--json"]) == 2
    assert any(f"{file_name} ends with an unfinished" in error for error in json.loads(capsys.readouterr().out)["errors"])
    server = SimpleNamespace(serve_forever=lambda: None, server_close=lambda: None)
    monkeypatch.setattr("vmga.cli.make_server", lambda *_args, **_kwargs: server)
    start = ["--ledger", str(path), "--state-db", str(tmp_path / "s.db"), "--policy", "policies/draft_assist.yaml", "--allow-unauthenticated"]
    assert broker_main(start) == 2
    assert "unfinished" in capsys.readouterr().err

    kept = evidence_integrity.set_aside_unfinished_line(tmp_path / file_name)
    assert kept.read_bytes() == b'{"n":"\xc3'
    assert broker_main(start) == 0
    JSONLVMGALedger(path, rotate_bytes=0).append({"n": 4})
    assert _numbers(path) == [1, 2, 3, 4]
