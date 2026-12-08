"""
无服务器导出 AuditGuard BFF OpenAPI 契约（SSOT）

用法：
    .\\.venv\\Scripts\\python.exe scripts\\export_openapi.py

产物：``frontend/openapi.json``（确定性排序、UTF-8、末尾换行）。
``tests/web/test_openapi_sync.py`` 会校验磁盘契约与运行时 ``app.openapi()`` 完全一致。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
DEFAULT_OUTPUT = REPO_ROOT / "frontend" / "openapi.json"

if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from auditguard.web.app import create_app


def export_openapi(output_path: Path) -> Path:
    """构建应用并写出 OpenAPI JSON（不启动服务器、不触碰索引文件）。"""
    app = create_app(enable_file_lock=False)
    schema = app.openapi()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        schema,
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )
    output_path.write_text(f"{payload}\n", encoding="utf-8")
    return output_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="导出 AuditGuard BFF OpenAPI 契约")
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT),
        help="输出路径（默认 frontend/openapi.json）",
    )
    args = parser.parse_args(argv)
    target = export_openapi(Path(args.output))
    print(f"OpenAPI exported: {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
