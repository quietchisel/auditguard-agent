"""AuditGuard M2 只读 BFF 包（FastAPI + SQLite WAL 读索引）。"""

from auditguard.web.app import create_app

__all__ = ["create_app"]
