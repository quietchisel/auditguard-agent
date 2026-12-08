"""CLI 启动护栏：demo 模式回环绑定与单 worker 硬校验。"""

from __future__ import annotations

import pytest
import uvicorn

from auditguard.web.__main__ import LOOPBACK_HOSTS, main


def test_loopback_hosts_are_exact() -> None:
    assert LOOPBACK_HOSTS == frozenset({"127.0.0.1", "localhost", "::1"})


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "example.com", "::"])
def test_non_loopback_host_is_rejected(host: str, capsys) -> None:
    assert main(["--host", host]) == 2
    captured = capsys.readouterr()
    assert "拒绝启动" in captured.err
    assert host in captured.err


@pytest.mark.parametrize("workers", [0, 2, 4, -1])
def test_workers_must_be_one(workers: int, capsys) -> None:
    assert main(["--workers", str(workers)]) == 2
    captured = capsys.readouterr()
    assert "拒绝启动" in captured.err


def test_valid_arguments_delegate_to_uvicorn(monkeypatch, tmp_path) -> None:
    recorded: dict[str, object] = {}

    def fake_run(app, **kwargs) -> None:
        recorded["app"] = app
        recorded.update(kwargs)

    monkeypatch.setattr(uvicorn, "run", fake_run)
    exit_code = main(
        [
            "--host",
            "localhost",
            "--port",
            "8123",
            "--log-path",
            str(tmp_path / "audit.jsonl"),
            "--db-path",
            str(tmp_path / "workbench.db"),
        ]
    )
    assert exit_code == 0
    assert recorded["host"] == "localhost"
    assert recorded["port"] == 8123
    assert recorded["workers"] == 1
    assert recorded["log_level"] == "info"
    assert recorded["app"] is not None


def test_file_lock_cannot_be_disabled_from_cli() -> None:
    """生产入口不暴露 --no-file-lock，避免绕过单实例锁。"""
    from auditguard.web.__main__ import build_parser

    with pytest.raises(SystemExit):
        build_parser().parse_args(["--no-file-lock"])


def test_create_app_rejects_unknown_auth_mode(tmp_path) -> None:
    from auditguard.web.app import create_app

    with pytest.raises(ValueError, match="demo_unauthenticated"):
        create_app(auth_mode="oidc", enable_file_lock=False)


def test_create_app_rejects_db_path_equal_to_log_path(tmp_path) -> None:
    """SQLite 索引与 JSONL 真值源同路径会销毁唯一账本。"""
    from auditguard.web.app import create_app

    shared = tmp_path / "audit.jsonl"
    shared.write_text('{"event_id": "keep-me"}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="同一文件"):
        create_app(log_path=shared, db_path=shared, enable_file_lock=False)

    # 真值源必须原样保留（create_app 在构造 store 之前就失败）。
    assert shared.read_text(encoding="utf-8") == '{"event_id": "keep-me"}\n'
