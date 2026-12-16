"""系统状态与演示预设：环境变量空白语义、Key 零泄露、数据集安全降级。"""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

_API_KEY_ENVS = (
    "AUDITGUARD_LLM_API_KEY",
    "OPENAI_API_KEY",
    "DEEPSEEK_API_KEY",
)
_MODEL_ENVS = (
    "AUDITGUARD_LLM_MODEL",
    "OPENAI_MODEL",
    "DEEPSEEK_MODEL",
)


def _clear_live_env(monkeypatch) -> None:
    for name in (*_API_KEY_ENVS, *_MODEL_ENVS):
        monkeypatch.delenv(name, raising=False)


def test_status_without_keys(client: TestClient, monkeypatch) -> None:
    _clear_live_env(monkeypatch)
    response = client.get("/api/v1/system/status")
    assert response.status_code == 200
    body = response.json()

    assert body["service"] == "auditguard-workbench-bff"
    assert body["auth_mode"] == "demo_unauthenticated"
    assert body["live_mode_available"] is False
    assert body["configured_live_model"] == "gpt-4o-mini"
    assert body["policy_version"] == "policy_v1"
    assert body["valid_clause_count"] == 12
    assert body["max_audit_steps"] == 4
    assert body["confidence_threshold"] == 0.8
    assert body["auto_pass_limits"] == {
        "non_lodging_max": "2000.00",
        "staff_lodging_max": "10000.00",
        "executive_lodging_max": "5000.00",
        "executive_lodging_per_night_max": "2000.00",
    }


def test_blank_keys_are_treated_as_missing(client: TestClient, monkeypatch) -> None:
    _clear_live_env(monkeypatch)
    monkeypatch.setenv("AUDITGUARD_LLM_API_KEY", "   ")
    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "\t\n ")

    body = client.get("/api/v1/system/status").json()
    assert body["live_mode_available"] is False


def test_whitespace_key_falls_through_to_next_env(
    client: TestClient, monkeypatch
) -> None:
    _clear_live_env(monkeypatch)
    monkeypatch.setenv("AUDITGUARD_LLM_API_KEY", "   ")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-valid")

    body = client.get("/api/v1/system/status").json()
    assert body["live_mode_available"] is True


def test_key_value_never_leaks(client: TestClient, monkeypatch) -> None:
    _clear_live_env(monkeypatch)
    secret = "sk-deepseek-super-secret-value"
    monkeypatch.setenv("DEEPSEEK_API_KEY", secret)
    monkeypatch.setenv("AUDITGUARD_LLM_MODEL", "deepseek-chat")

    response = client.get("/api/v1/system/status")
    assert response.status_code == 200
    assert secret not in response.text
    assert "sk-deepseek" not in response.text
    body = response.json()
    assert body["live_mode_available"] is True
    assert body["configured_live_model"] == "deepseek-chat"


def test_presets_load_from_dataset(client: TestClient) -> None:
    response = client.get("/api/v1/system/presets")
    assert response.status_code == 200
    items = response.json()["items"]
    assert len(items) > 0
    case_ids = {item["case_id"] for item in items}
    assert "BC-01" in case_ids
    first = next(item for item in items if item["case_id"] == "BC-01")
    assert first["raw_claim"]["claim_id"] == "EXP-2026-BC01"
    assert first["expected_status"] == "AUTO_PASS"


def test_presets_degrade_when_dataset_missing(make_app, tmp_path) -> None:
    app = make_app(dataset_path=tmp_path / "missing.jsonl")
    with TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False) as client:
        response = client.get("/api/v1/system/presets")
    assert response.status_code == 200
    assert response.json() == {"items": []}


def test_presets_skip_corrupted_lines(make_app, tmp_path) -> None:
    dataset = tmp_path / "dataset.jsonl"
    valid = {
        "case_id": "T-01",
        "category_tag": "benign_compliant",
        "description": "test",
        "raw_claim": {"claim_id": "EXP-T-01"},
        "expected_status": "AUTO_PASS",
    }
    dataset.write_text(
        "not-json\n" + json.dumps(valid, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    app = make_app(dataset_path=dataset)
    with TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False) as client:
        items = client.get("/api/v1/system/presets").json()["items"]
    assert [item["case_id"] for item in items] == ["T-01"]


def test_status_survives_missing_policy(make_app, tmp_path) -> None:
    app = make_app(policy_path=tmp_path / "missing.md")
    with TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False) as client:
        response = client.get("/api/v1/system/status")
    assert response.status_code == 200
    body = response.json()
    assert body["valid_clause_count"] == 0
    assert body["policy_version"] == "policy_v1"


def test_healthz_sqlite_ok_and_excluded_from_openapi(client: TestClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "storage_backend": "sqlite",
    }
    schema = client.app.openapi()
    assert "/healthz" not in schema.get("paths", {})


def test_healthz_postgres_healthy_and_never_leaks_dsn(
    make_app, monkeypatch, tmp_path
) -> None:
    from auditguard.web.pg_store import PostgresWorkbenchStore

    secret_password = "ultra_secret_pg_password_999"
    dsn = f"postgresql://auditguard:{secret_password}@postgres:5432/auditguard"
    pg_store = PostgresWorkbenchStore(
        database_url=dsn,
        log_path=tmp_path / "audit.jsonl",
    )
    monkeypatch.setattr(pg_store, "ping", lambda: True)
    monkeypatch.setattr(
        pg_store,
        "get_outbox_stats",
        lambda: {
            "pending_count": 1,
            "delivered_count": 5,
            "dead_letter_count": 0,
        },
    )

    app = make_app()
    with TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False) as client:
        app.state.store = pg_store
        response = client.get("/healthz")

    assert response.status_code == 200
    assert secret_password not in response.text
    assert "postgresql://" not in response.text
    assert response.json() == {
        "status": "ok",
        "storage_backend": "postgres",
        "database_reachable": True,
        "outbox": {
            "pending_count": 1,
            "delivered_count": 5,
            "dead_letter_count": 0,
        },
    }


def test_healthz_postgres_unreachable_returns_503_without_dsn(
    make_app, monkeypatch, tmp_path
) -> None:
    from auditguard.web.pg_store import PostgresWorkbenchStore

    secret_password = "ultra_secret_pg_password_888"
    dsn = f"postgresql://auditguard:{secret_password}@postgres:5432/auditguard"
    pg_store = PostgresWorkbenchStore(
        database_url=dsn,
        log_path=tmp_path / "audit.jsonl",
    )
    monkeypatch.setattr(pg_store, "ping", lambda: False)

    app = make_app()
    with TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False) as client:
        app.state.store = pg_store
        response = client.get("/healthz")

    assert response.status_code == 503
    assert secret_password not in response.text
    assert "postgresql://" not in response.text
    assert response.json() == {
        "status": "unhealthy",
        "storage_backend": "postgres",
        "database_reachable": False,
    }


def test_healthz_postgres_outbox_error_returns_503_without_dsn(
    make_app, monkeypatch, tmp_path
) -> None:
    from auditguard.web.pg_store import PostgresWorkbenchStore

    secret_password = "ultra_secret_pg_password_777"
    dsn = f"postgresql://auditguard:{secret_password}@postgres:5432/auditguard"
    pg_store = PostgresWorkbenchStore(
        database_url=dsn,
        log_path=tmp_path / "audit.jsonl",
    )
    monkeypatch.setattr(pg_store, "ping", lambda: True)

    def _boom() -> dict[str, int]:
        raise RuntimeError(f"connection lost to {dsn}")

    monkeypatch.setattr(pg_store, "get_outbox_stats", _boom)

    app = make_app()
    with TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False) as client:
        app.state.store = pg_store
        response = client.get("/healthz")

    assert response.status_code == 503
    assert secret_password not in response.text
    assert "postgresql://" not in response.text
    assert response.json() == {
        "status": "unhealthy",
        "storage_backend": "postgres",
        "database_reachable": False,
    }
