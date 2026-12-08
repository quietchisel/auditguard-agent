"""
AuditGuard M2 只读 BFF CLI 入口（``python -m auditguard.web``）

``demo_unauthenticated`` 模式下强制 Fail-Closed：
- 监听地址必须为回环地址（127.0.0.1 / localhost / ::1），严禁 0.0.0.0 暴露；
- 工作进程数必须为 1（进程内 RLock 与 SQLite 单写者假设仅对单进程成立）。
违规立即以非零码退出，绝不带病启动。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from auditguard.web.app import LOOPBACK_HOSTS, create_app

__all__ = ["LOOPBACK_HOSTS", "build_parser", "main"]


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
    parser.add_argument("--policy-path", default=None, help="制度文件路径")
    parser.add_argument("--dataset-path", default=None, help="评测预设数据集路径")
    parser.add_argument(
        "--log-level",
        default="info",
        choices=["critical", "error", "warning", "info", "debug", "trace"],
        help="uvicorn 日志级别",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """解析参数并启动 uvicorn；安全约束违规时返回非零退出码。"""
    args = build_parser().parse_args(argv)

    if args.auth_mode == "demo_unauthenticated":
        if args.host not in LOOPBACK_HOSTS:
            print(
                "拒绝启动：demo_unauthenticated 模式仅允许监听回环地址 "
                f"{sorted(LOOPBACK_HOSTS)}，当前 --host={args.host!r}",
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

    app = create_app(
        log_path=Path(args.log_path) if args.log_path else None,
        db_path=Path(args.db_path) if args.db_path else None,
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
