"""
跨平台单实例文件锁（Windows: msvcrt / Unix: fcntl）

用于保证 M2 单进程写者约束：``logs/.workbench.lock`` 被第二个 BFF 实例
抢占时立即失败，避免 SQLite 单写者与进程内 RLock 假设被多进程悄悄打破。

设计要点：
- 严禁无条件 ``import fcntl``（Windows 不存在该模块），按平台分支导入；
- 锁与打开的文件句柄绑定，进程退出（含被强杀）时由操作系统可靠释放；
- 测试可通过 ``create_app(enable_file_lock=False)`` 关闭，以便并发 TestClient。
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import IO, Self

__all__ = ["LockAlreadyHeldError", "SingleInstanceLock"]


class LockAlreadyHeldError(RuntimeError):
    """目标锁文件已被其他进程/实例独占持有。"""


class SingleInstanceLock:
    """基于平台原生字节区间锁的单实例互斥锁。"""

    def __init__(self, path: Path | str) -> None:
        self._path = Path(path)
        self._handle: IO[bytes] | None = None

    @property
    def path(self) -> Path:
        return self._path

    def acquire(self) -> None:
        """尝试非阻塞获取独占锁；已被持有时抛 ``LockAlreadyHeldError``。"""
        if self._handle is not None:
            raise LockAlreadyHeldError("当前实例已持有该锁")

        self._path.parent.mkdir(parents=True, exist_ok=True)
        handle = self._path.open("a+b")
        try:
            if sys.platform == "win32":
                self._lock_windows(handle)
            else:
                self._lock_posix(handle)
        except BaseException:
            handle.close()
            raise
        self._handle = handle

    def release(self) -> None:
        """释放锁并关闭句柄（可重复调用）。"""
        handle = self._handle
        if handle is None:
            return
        self._handle = None
        try:
            if sys.platform == "win32":
                self._unlock_windows(handle)
            else:
                self._unlock_posix(handle)
        finally:
            handle.close()

    def __enter__(self) -> Self:
        self.acquire()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
        self.release()
        return False

    @staticmethod
    def _lock_windows(handle: IO[bytes]) -> None:
        if sys.platform != "win32":
            raise RuntimeError("Windows file locking is only supported on win32")
        import msvcrt

        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b"\0")
            handle.flush()
        handle.seek(0)
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise LockAlreadyHeldError("工作台锁已被其他实例持有") from exc

    @staticmethod
    def _unlock_windows(handle: IO[bytes]) -> None:
        if sys.platform != "win32":
            raise RuntimeError("Windows file locking is only supported on win32")
        import msvcrt

        handle.seek(0)
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            # 句柄即将关闭，操作系统会兜底释放；此处不掩盖原始退出路径。
            pass

    @staticmethod
    def _lock_posix(handle: IO[bytes]) -> None:
        import importlib
        from typing import Any, cast

        fcntl = cast(Any, importlib.import_module("fcntl"))

        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise LockAlreadyHeldError("工作台锁已被其他实例持有") from exc

    @staticmethod
    def _unlock_posix(handle: IO[bytes]) -> None:
        import importlib
        from typing import Any, cast

        fcntl = cast(Any, importlib.import_module("fcntl"))

        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
