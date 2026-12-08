"""强类型只读契约：金额定点字符串、冻结/禁额外字段、D3 历史兼容。"""

from __future__ import annotations

from decimal import Decimal

import pytest
from pydantic import ValidationError

from auditguard.web.api_schemas import (
    AlertView,
    ClaimDetailResponse,
    ClaimSummaryItem,
    ErrorEnvelope,
    ErrorResponse,
    SystemStatusResponse,
    _serialize_money,
)


def _summary(**overrides) -> ClaimSummaryItem:
    payload = {
        "claim_id": "EXP-2026-001",
        "effective_status": "AUTO_PASS",
        "has_system_fallback": False,
        "has_infra_llm_error": False,
        "event_count": 1,
        "etag": "event-1",
    }
    payload.update(overrides)
    return ClaimSummaryItem(**payload)


def test_money_serializes_as_two_decimal_string() -> None:
    item = _summary(
        amount=Decimal("99990000.00"),
        max_amount_diff=Decimal("0.10"),
    )
    payload = item.model_dump(mode="json")
    assert payload["amount"] == "99990000.00"
    assert payload["max_amount_diff"] == "0.10"
    assert isinstance(payload["amount"], str)


def test_money_python_dump_keeps_decimal() -> None:
    item = _summary(amount=Decimal("1560.00"))
    payload = item.model_dump(mode="python")
    assert payload["amount"] == Decimal("1560.00")
    assert isinstance(payload["amount"], Decimal)


def test_money_preserves_more_than_two_decimals_from_legacy_logs() -> None:
    """M1 历史 amount_diff 可能超过两位小数：原值输出，不 500、不舍入。"""
    assert _serialize_money(Decimal("1.005")) == "1.005"
    item = _summary(amount=Decimal("1.005"))
    assert item.model_dump(mode="json")["amount"] == "1.005"


def test_money_rejects_non_finite() -> None:
    with pytest.raises(ValueError, match="有限"):
        _serialize_money(Decimal("NaN"))


def test_snapshot_fields_default_to_none_for_m1_logs() -> None:
    item = _summary()
    assert item.raw_claim_snapshot is None
    assert item.amount is None
    assert item.merchant is None
    assert item.reason is None
    assert item.category is None
    assert item.city is None
    assert item.claim_date is None
    assert item.nights is None
    assert item.employee_level is None

    detail = ClaimDetailResponse(
        claim_id="EXP-2026-001",
        effective_status="NEEDS_HUMAN_REVIEW",
        has_system_fallback=False,
        has_infra_llm_error=False,
        etag="event-1",
    )
    payload = detail.model_dump(mode="json")
    for field_name in (
        "raw_claim_snapshot",
        "amount",
        "merchant",
        "reason",
        "category",
        "city",
        "claim_date",
        "nights",
        "employee_level",
    ):
        assert payload[field_name] is None


def test_models_forbid_extra_fields() -> None:
    with pytest.raises(ValidationError):
        ClaimSummaryItem(
            claim_id="EXP-1",
            effective_status="AUTO_PASS",
            has_system_fallback=False,
            has_infra_llm_error=False,
            event_count=1,
            etag="e",
            forged_status="AUTO_PASS",
        )


def test_models_are_frozen() -> None:
    item = _summary()
    with pytest.raises(ValidationError):
        item.claim_id = "EXP-2"  # type: ignore[misc]


def test_error_envelope_shape() -> None:
    response = ErrorResponse(
        error=ErrorEnvelope(
            code="CLAIM_NOT_FOUND",
            message="指定报销单不存在",
            request_id="req_abc",
        )
    )
    payload = response.model_dump(mode="json")
    assert payload == {
        "error": {
            "code": "CLAIM_NOT_FOUND",
            "message": "指定报销单不存在",
            "request_id": "req_abc",
            "details": {},
            "retryable": False,
        }
    }


def test_alert_view_amount_is_string() -> None:
    alert = AlertView(
        rule_id="RULE_B",
        message="拆单",
        amount_diff=Decimal("250.00"),
        policy_ref="Rule B: 跨单拆单规避审批",
        canonical_clause_id="POL-1.2",
    )
    payload = alert.model_dump(mode="json")
    assert payload["amount_diff"] == "250.00"
    assert payload["canonical_clause_id"] == "POL-1.2"


def test_system_status_money_fields_are_strings() -> None:
    status = SystemStatusResponse(
        service="auditguard-workbench-bff",
        version="0.2.0",
        auth_mode="demo_unauthenticated",
        default_mode="mock",
        live_mode_available=False,
        configured_live_model="gpt-4o-mini",
        policy_version="policy_v1",
        valid_clause_count=12,
        max_audit_steps=4,
        confidence_threshold=0.8,
        auto_pass_limits={
            "non_lodging_max": Decimal("2000.00"),
            "staff_lodging_max": Decimal("10000.00"),
            "executive_lodging_max": Decimal("5000.00"),
            "executive_lodging_per_night_max": Decimal("2000.00"),
        },
    )
    payload = status.model_dump(mode="json")
    assert payload["auto_pass_limits"] == {
        "non_lodging_max": "2000.00",
        "staff_lodging_max": "10000.00",
        "executive_lodging_max": "5000.00",
        "executive_lodging_per_night_max": "2000.00",
    }
