"""A policy setting is enforced or rejected, never quietly ignored."""

import pytest

from boundary_helpers import Rig
from vmga.vmga_adapter import VMGAPolicy, load_vmga_policy


def propose(tmp_path, rules, action="send", **fields):
    result = Rig(tmp_path / "s.db", rules).propose(action, **fields)
    return result["status"], result["rule_id"]


def test_denied_actions_match_regardless_of_case(tmp_path):
    rules = {"denied_actions": ["SEND"], "approval_required": {"send": False}}
    assert propose(tmp_path, rules) == ("DENY", "vmga_explicit_deny")


def test_explicitly_empty_allowlist_allows_nothing(tmp_path):
    assert propose(tmp_path, {"allowed_actions": []}, "read") == ("DENY", "vmga_not_allowed")


@pytest.mark.parametrize("action", ["download_attachment", "mark_read", "move"])
@pytest.mark.parametrize("required, status", [(True, "REVIEW_REQUIRED"), (False, "ALLOW")])
def test_per_action_approval_applies_to_every_accepted_key(tmp_path, action, required, status):
    rules = {"kinetic_requires_approval": not required, "approval_required": {action: required}}
    assert propose(tmp_path, rules, action)[0] == status


@pytest.mark.parametrize("rules", [
    {"approval_required": {"send": None}},
    {"approval_required": {"send": "false"}},
    {"baseline_denies": {"credential_transmission": None}},
    {"draft_policy": {"allow_external_recipients": "false"}},
    {"domain_policy": {"external_domain_deny": 0}},
    {"kinetic_requires_approval": "no"},
    {"ledger_required_for_kinetic": None},
    {"content_analysis": {"enforce_risk_threshold": "yes"}},
    {"lockdown_threshold": None},
    {"lockdown_threshold": 0},
    {"proposal_ttl_seconds": True},
    {"draft_policy": {"max_length": "5000"}},
    {"label_allowlist": "Priority"},
    {"domain_policy": {"internal_domains": "example.com"}},
    {"approval_workflow": {"approver_allowlist": [1]}},
    {"approval_required": None},
])
def test_ambiguous_policy_values_are_rejected_at_load(rules):
    with pytest.raises(ValueError):
        VMGAPolicy.validate_rules(rules)


@pytest.mark.parametrize("label, status", [("Priority", "ALLOW"), ("TRASH", "DENY"), ("priority", "DENY")])
def test_label_allowlist_is_enforced(tmp_path, label, status):
    rules = {"label_allowlist": ["Priority"], "approval_required": {"apply_label": False}}
    result = Rig(tmp_path / "s.db", rules).propose("apply_label", message_ids=["m1"], parameters={"label": label})
    assert result["status"] == status
    assert status == "ALLOW" or result["rule_id"] == "vmga_label_not_allowed"


def test_high_risk_indicator_forces_review_of_an_auto_approved_action(tmp_path):
    rules = {"approval_required": {"send": False}, "high_risk_indicators": ["legal_threat"]}
    assert propose(tmp_path, rules, content="lawsuit") == ("REVIEW_REQUIRED", "vmga_high_risk_review_required")
    assert propose(tmp_path, rules, content="lunch")[0] == "ALLOW"


@pytest.mark.parametrize("limit, enforce, status", [(0, True, "REVIEW_REQUIRED"), (1, True, "ALLOW"), (0, False, "ALLOW")])
def test_risk_threshold_limits_auto_allow(tmp_path, limit, enforce, status):
    rules = {
        "approval_required": {"send": False},
        "content_analysis": {"enforce_risk_threshold": enforce, "max_risk_score_auto_allow": limit},
    }
    assert propose(tmp_path, rules, content="lawsuit", sender="me@example.com")[0] == status


def test_explicitly_empty_label_allowlist_allows_no_label(tmp_path):
    rules = {"label_allowlist": [], "approval_required": {"apply_label": False}}
    assert propose(tmp_path, rules, "apply_label", parameters={"label": "Priority"}) == ("DENY", "vmga_label_not_allowed")


@pytest.mark.parametrize("expiration, seconds", [
    (3600, 3600), ("3600", 3600), ("90m", 5400), ("2h", 7200), (1, 1),
    (31_536_000, 31_536_000), ("8760h", 31_536_000),
])
def test_supported_approval_lifetimes(expiration, seconds):
    policy = VMGAPolicy("test", {"approval_workflow": {"expiration": expiration}})
    assert policy.approval_expiry_seconds == seconds


@pytest.mark.parametrize("expiration", [
    None, "", True, 1.5, "1.5h", 0, "0h", -5, "-5", "1d", "h", [3600], 31_536_001, "8761h",
])
def test_unusable_approval_lifetimes_are_rejected(expiration):
    with pytest.raises(ValueError, match="expiration"):
        VMGAPolicy.validate_rules({"approval_workflow": {"expiration": expiration}})


def test_an_omitted_approval_lifetime_is_one_hour():
    assert VMGAPolicy("test", {"approval_workflow": {}}).approval_expiry_seconds == 3600


@pytest.mark.parametrize("text", ["", "# only a comment\n", "false\n", "[]\n", "0\n", "allowed_actions: [read\n"])
def test_a_policy_file_that_is_not_a_mapping_is_rejected(tmp_path, text):
    path = tmp_path / "policy.yaml"
    path.write_text(text)
    with pytest.raises(ValueError):
        load_vmga_policy(str(path))


def test_an_explicitly_empty_policy_mapping_still_loads(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text("{}\n")
    assert load_vmga_policy(str(path)) == {}
