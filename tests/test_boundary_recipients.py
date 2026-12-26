"""Cc, Bcc, Reply-To and Subject are part of what a proposal sends."""

import json

import pytest

from boundary_helpers import Rig

AUTO_SEND = {"approval_required": {"send": False}}


@pytest.mark.parametrize("extra", [
    {"bcc": "x@outside.invalid"},
    {"cc": ["x@outside.invalid"]},
    {"parameters": {"bcc": ["me@example.com", "x@outside.invalid"]}},
    {"reply_to": "x@outside.invalid"},
])
def test_external_address_in_any_header_is_denied_like_an_external_recipient(tmp_path, extra):
    result = Rig(tmp_path / "s.db", AUTO_SEND).propose(**extra)
    assert (result["status"], result["rule_id"]) == ("DENY", "vmga_external_recipient_deny")
    assert "external_recipient" in result["risk_flags"]


def test_external_bcc_on_a_draft_is_denied(tmp_path):
    result = Rig(tmp_path / "s.db").propose("create_draft", bcc="x@outside.invalid")
    assert result["rule_id"] == "vmga_draft_external_recipient_deny"


def test_bulk_check_counts_cc_and_bcc(tmp_path):
    rig = Rig(tmp_path / "s.db")
    five = [f"u{i}@example.com" for i in range(5)]
    assert rig.propose(cc=five, bcc=five)["rule_id"] == "vmga_baseline_bulk_deny"
    assert rig.propose(cc=five, bcc=five[:4])["rule_id"] == "vmga_kinetic_approval_required"


@pytest.mark.parametrize("recipient", ["x@outside.invalid,me@example.com", "x@outside.invalid\nBcc: me@example.com", "me@example.com x@outside.invalid"])
def test_packed_recipient_string_is_not_internal(tmp_path, recipient):
    adapter = Rig(tmp_path / "s.db", AUTO_SEND).adapter
    assert adapter.propose_action("send", "a", recipients=[recipient], content="x")["status"] == "DENY"


def test_internal_domain_match_ignores_case(tmp_path):
    rig = Rig(tmp_path / "s.db", AUTO_SEND)
    assert rig.propose(recipients=["Me@Example.COM"])["status"] == "ALLOW"
    assert rig.propose(recipients=["me@XN--80AK6AA92E.EXAMPLE"])["error_code"] == "vmga_broker_bad_request"


def test_subject_is_scanned_by_baseline_denies(tmp_path):
    result = Rig(tmp_path / "s.db").propose(subject="your password is hunter2")
    assert result["rule_id"] == "vmga_baseline_credential_deny"


@pytest.mark.parametrize("content, rule", [
    ("wire\ntransfer today", "vmga_baseline_financial_deny"),
    ("\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44", "vmga_baseline_credential_deny"),
])
def test_line_wraps_and_compatibility_characters_do_not_hide_terms(tmp_path, content, rule):
    assert Rig(tmp_path / "s.db").propose(content=content)["rule_id"] == rule


def test_reviewer_and_evidence_see_cc_and_bcc_counts(tmp_path, capsys):
    from vmga.cli import operator_main

    rig = Rig(tmp_path / "s.db")
    result = rig.propose(cc=["a@example.com"], bcc=["b@example.com", "c@example.com"])
    assert rig.events("vmga_proposal_received")[0]["recipient_count"] == 4
    args = ["--state-db", str(tmp_path / "s.db"), "--json", "show", result["proposal_id"]]
    assert operator_main(args) == 0
    shown = json.loads(capsys.readouterr().out)
    assert (shown["recipient_count"], shown["cc_count"], shown["bcc_count"]) == (4, 1, 2)
    rig.approve(result)
    assert operator_main(args) == 0
    assert json.loads(capsys.readouterr().out)["bcc_count"] == 2
