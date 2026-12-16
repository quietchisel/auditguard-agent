"""
AuditGuard M2 只读 BFF CLI 入口（``python -m auditguard.web``）

``demo_unauthenticated`` 模式下强制 Fail-Closed：
- 默认监听地址必须为回环地址（127.0.0.1 / localhost / ::1），严禁 0.0.0.0 暴露；
- 仅当显式设置 ``AUDITGUARD_ALLOW_CONTAINER_BIND`` 为 ``1`` / ``true`` / ``yes``
  （忽略大小写与前后空白）时，允许绑定 ``0.0.0.0`` 供受控容器端口映射使用；
- 工作进程数必须为 1（进程内 RLock 与 SQLite 单写者假设仅对单进程成立）。
违规立即以非零码退出，绝不带病启动。
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

from auditguard.agent import DEFAULT_AUDIT_LOG_PATH
from auditguard.web.app import LOOPBACK_HOSTS, create_app
from auditguard.web.file_lock import LockAlreadyHeldError, SingleInstanceLock
from auditguard.web.pg_store import PostgresWorkbenchStore, redact_database_url
from auditguard.web.store import WorkbenchStore

__all__ = [
    "ALLOW_CONTAINER_BIND_ENV",
    "CONTAINER_BIND_HOST",
    "LOOPBACK_HOSTS",
    "build_migrate_parser",
    "build_parser",
    "build_rebuild_parser",
    "is_container_bind_allowed",
    "main",
]

ALLOW_CONTAINER_BIND_ENV = "AUDITGUARD_ALLOW_CONTAINER_BIND"
CONTAINER_BIND_HOST = "0.0.0.0"
_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes"})


def is_container_bind_allowed() -> bool:
    """仅当 AUDITGUARD_ALLOW_CONTAINER_BIND 为 1/true/yes（忽略大小写与空白）时返回 True。"""
    raw = os.getenv(ALLOW_CONTAINER_BIND_ENV)
    if raw is None:
        return False
    return raw.strip().lower() in _TRUTHY_ENV_VALUES


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m auditguard.web",
        description="AuditGuard M2 只读工作台 BFF（默认仅监听回环地址）。",
    )
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（仅允许回环）")
    parser.add_argument("--port", type=int, default=8000, help="监听端口")
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help="工作进程数（demo_unauthenticated 模式强制为 1）",
    )
    parser.add_argument(
        "--auth-mode",
        default="demo_unauthenticated",
        choices=["demo_unauthenticated"],
        help="认证模式（M2 仅支持 demo_unauthenticated）",
    )
    parser.add_argument("--log-path", default=None, help="audit.jsonl 路径")
    parser.add_argument("--db-path", default=None, help="SQLite 读索引路径")
    parser.add_argument(
        "--database-url",
        default=None,
        help="PostgreSQL 连接串（优先于 AUDITGUARD_DATABASE_URL）",
    )
    parser.add_argument("--policy-path", default=None, help="制度文件路径")
    parser.add_argument("--dataset-path", default=None, help="评测预设数据集路径")
    parser.add_argument(
        "--log-level",
        default="info",
        choices=["critical", "error", "warning", "info", "debug", "trace"],
        help="uvicorn 日志级别",
    )
    return parser


def build_rebuild_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m auditguard.web rebuild-index",
        description="从 audit.jsonl 原位重建 SQLite 投影索引（保留不可重建业务表）。",
    )
    parser.add_argument("--log-path", default=None, help="audit.jsonl 路径")
    parser.add_argument("--db-path", default=None, help="SQLite 读索引路径")
    return parser


def build_migrate_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m auditguard.web migrate",
        description="执行 PostgreSQL 版本化 SQL 迁移（带咨询锁与幂等保护）。",
    )
    parser.add_argument(
        "--database-url",
        default=None,
        help="PostgreSQL 连接串（缺省读取 AUDITGUARD_DATABASE_URL）",
    )
    return parser


def _run_migrate(argv: list[str]) -> int:
    args = build_migrate_parser().parse_args(argv)
    resolved_url = (
        args.database_url.strip()
        if isinstance(args.database_url, str) and args.database_url.strip()
        else (os.getenv("AUDITGUARD_DATABASE_URL") or "").strip()
    )
    if not resolved_url:
        print(
            "迁移失败：未提供 --database-url 或环境变量 AUDITGUARD_DATABASE_URL",
            file=sys.stderr,
        )
        return 2

    store = PostgresWorkbenchStore(
        database_url=resolved_url,
        log_path=DEFAULT_AUDIT_LOG_PATH,
    )
    try:
        store.open(run_migrations=False)
        applied = store.run_migrations()
    except Exception as exc:  # noqa: BLE001 (脱敏输出，绝不打印连接串明文密码)
        print(
            f"迁移失败（{redact_database_url(resolved_url)}）：{type(exc).__name__}",
            file=sys.stderr,
        )
        return 1
    finally:
        store.close()

    summary = {
        "database_url": store.redacted_database_url,
        "applied_migrations": applied,
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0


def _resolve_cli_path(
    explicit: str | None, env_name: str, default: Path
) -> Path:
    if explicit is not None:
        return Path(explicit).expanduser()
    env_value = (os.getenv(env_name) or "").strip()
    if env_value:
        return Path(env_value).expanduser()
    return default


def _run_rebuild_index(argv: list[str]) -> int:
    args = build_rebuild_parser().parse_args(argv)
    resolved_log = _resolve_cli_path(
        args.log_path, "AUDITGUARD_AUDIT_LOG_PATH", DEFAULT_AUDIT_LOG_PATH
    )
    resolved_db = (
        Path(args.db_path).expanduser()
        if args.db_path is not None
        else _resolve_cli_path(
            None,
            "AUDITGUARD_WORKBENCH_DB_PATH",
            resolved_log.parent / "workbench.db",
        )
    )
    if os.path.normcase(str(resolved_db.resolve())) == os.path.normcase(
        str(resolved_log.resolve())
    ):
        print(
            "重建失败：db_path 与 log_path 不能指向同一文件",
            file=sys.stderr,
        )
        return 2

    lock = SingleInstanceLock(resolved_log.parent / ".workbench.lock")
    try:
        lock.acquire()
    except LockAlreadyHeldError:
        print(
            "索引重建失败：工作台单实例锁已被占用，Web 服务或其他重建进程正在运行，"
            "请先停止后再执行索引重建",
            file=sys.stderr,
        )
        return 1
    except OSError as exc:
        print(f"索引重建失败：{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    try:
        store = WorkbenchStore(
            db_path=resolved_db,
            log_path=resolved_log,
            recover_zombies=False,
        )
        stats = store.rebuild_index_only()
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(f"索引重建失败：{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        lock.release()

    summary = {
        "valid_events": stats.valid_events,
        "deduped_events": stats.deduped_events,
        "corrupted_lines": stats.corrupted_lines,
        "projected_claims": stats.projected_claims,
        "log_path": stats.log_path,
        "db_path": stats.db_path,
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    """解析参数并启动 uvicorn 或执行 rebuild-index 子命令；安全约束违规或失败时返回非零退出码。"""
    effective_argv = sys.argv[1:] if argv is None else list(argv)
    if effective_argv and effective_argv[0] == "rebuild-index":
        return _run_rebuild_index(effective_argv[1:])
    if effective_argv and effective_argv[0] == "migrate":
        return _run_migrate(effective_argv[1:])

    args = build_parser().parse_args(effective_argv)

    if args.auth_mode == "demo_unauthenticated":
        container_bind_enabled = (
            args.host == CONTAINER_BIND_HOST and is_container_bind_allowed()
        )
        if args.host not in LOOPBACK_HOSTS and not container_bind_enabled:
            print(
                "拒绝启动：demo_unauthenticated 模式仅允许监听回环地址 "
                f"{sorted(LOOPBACK_HOSTS)}，当前 --host={args.host!r}"
                f"（如需在受控容器内绑定 {CONTAINER_BIND_HOST}，"
                f"请显式设置 {ALLOW_CONTAINER_BIND_ENV}=true）",
                file=sys.stderr,
            )
            return 2
        if args.workers != 1:
            print(
                "拒绝启动：demo_unauthenticated 模式强制 --workers 1，"
                f"当前 --workers={args.workers}",
                file=sys.stderr,
            )
            return 2
        if container_bind_enabled:
            print(
                f"提示：已显式开启 {ALLOW_CONTAINER_BIND_ENV}，"
                f"当前处于受控容器绑定模式（--host={args.host}），"
                "请确保宿主机端口映射仅绑定回环地址（如 127.0.0.1:8000:8000）。",
                file=sys.stderr,
            )

    app = create_app(
        log_path=Path(args.log_path) if args.log_path else None,
        db_path=Path(args.db_path) if args.db_path else None,
        database_url=args.database_url,
        policy_path=Path(args.policy_path) if args.policy_path else None,
        dataset_path=Path(args.dataset_path) if args.dataset_path else None,
        auth_mode=args.auth_mode,
        # 生产入口固定启用单实例文件锁，不暴露关闭开关。
        enable_file_lock=True,
    )

    import uvicorn

    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        workers=1,
        log_level=args.log_level,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
