"""制度条款切片：12 条精确提取、截断规则、别名映射与反例拦截。"""

from __future__ import annotations

from pathlib import Path

import pytest

from auditguard.web.policy_index import (
    LEGACY_RULE_REF_TO_CLAUSE,
    PolicyIndex,
    PolicyIndexError,
)

POLICY_PATH = Path(__file__).resolve().parents[2] / "data" / "policy_v1.md"


@pytest.fixture(scope="module")
def policy() -> PolicyIndex:
    return PolicyIndex.from_file(POLICY_PATH)


def test_extracts_exactly_twelve_whitelisted_clauses(policy: PolicyIndex) -> None:
    assert len(policy.valid_clause_ids) == 12
    assert policy.valid_clause_ids == frozenset(
        {
            "POL-1.1",
            "POL-1.2",
            "POL-2.1",
            "POL-2.2",
            "POL-3.1",
            "POL-3.2",
            "POL-3.3",
            "POL-3.4",
            "POL-3.5",
            "POL-3.6",
            "POL-4.1",
            "POL-4.2",
        }
    )
    assert "POL-9.9" not in policy.valid_clause_ids


def test_clause_metadata_and_body(policy: PolicyIndex) -> None:
    clause = policy.get_clause("POL-3.1")
    assert clause is not None
    assert clause.chapter == "第 3 章 严禁报销负面清单（禁报项）"
    assert clause.title == "烟草、酒水及含酒精饮品"
    assert clause.body_text.startswith("严禁报销任何卷烟")
    assert "POL-3.2" not in clause.body_text


def test_body_is_truncated_at_next_top_level_clause(policy: PolicyIndex) -> None:
    for clause in policy.ordered_clauses():
        assert clause.body_text
        for other in policy.valid_clause_ids:
            if other != clause.clause_id:
                assert other not in clause.body_text


def test_last_clause_stops_at_horizontal_rule(policy: PolicyIndex) -> None:
    clause = policy.get_clause("POL-4.2")
    assert clause is not None
    assert "POL-9.9" not in clause.body_text
    assert "附注" not in clause.body_text


def test_line_numbers_point_to_real_clause_lines(policy: PolicyIndex) -> None:
    lines = policy.raw_text.splitlines()
    for clause in policy.ordered_clauses():
        assert f"**{clause.clause_id}**" in lines[clause.line_number - 1]


def test_legacy_aliases_map_to_canonical_clause(policy: PolicyIndex) -> None:
    assert LEGACY_RULE_REF_TO_CLAUSE["Rule A: 住宿/交通硬超标"] == "POL-2.1"
    assert LEGACY_RULE_REF_TO_CLAUSE["Rule B: 跨单拆单规避审批"] == "POL-1.2"
    rule_a_clause = policy.get_clause("Rule A: 住宿/交通硬超标")
    rule_b_clause = policy.get_clause("Rule B: 跨单拆单规避审批")
    assert rule_a_clause is not None
    assert rule_b_clause is not None
    assert rule_a_clause.clause_id == "POL-2.1"
    assert rule_b_clause.clause_id == "POL-1.2"


def test_indented_counterexample_is_rejected(policy: PolicyIndex) -> None:
    assert policy.get_clause("POL-9.9") is None
    assert policy.normalize_ref("POL-9.9") == "POL-9.9"


@pytest.mark.parametrize(
    "malicious",
    [
        "../../etc/passwd",
        "POL-1.1/../../secret",
        "POL-1.1\\..\\secret",
        "POL-1.1\x00",
        "POL-1.1\nPOL-2.1",
        "POL-3.1\n",
        "POL-3.1\t",
        "\nPOL-3.1",
        "POL-3.1\r",
        "POL\t1.1",
        "..",
        "",
        "   ",
        "POL-1.1; DROP TABLE meta",
        "POL-1.1.1.1",
    ],
)
def test_path_traversal_and_unknown_refs_are_rejected(
    policy: PolicyIndex, malicious: str
) -> None:
    assert policy.normalize_ref(malicious) is None
    assert policy.get_clause(malicious) is None


def test_clause_id_is_case_insensitive(policy: PolicyIndex) -> None:
    assert policy.normalize_ref("pol-3.1") == "POL-3.1"
    assert policy.get_clause("pol-3.1").clause_id == "POL-3.1"


def test_surrounding_spaces_are_tolerated(policy: PolicyIndex) -> None:
    assert policy.normalize_ref("  POL-3.1  ") == "POL-3.1"


def test_empty_policy_text_raises() -> None:
    with pytest.raises(PolicyIndexError):
        PolicyIndex.from_text("# 空制度\n\n没有任何条款", version="empty")


def test_unreadable_policy_file_raises(tmp_path) -> None:
    with pytest.raises(PolicyIndexError):
        PolicyIndex.from_file(tmp_path / "missing.md")
