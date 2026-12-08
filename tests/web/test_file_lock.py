"""跨平台单实例文件锁：互斥、可重入保护、释放与进程退出回收。"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from auditguard.web.file_lock import LockAlreadyHeldError, SingleInstanceLock

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"

_CHILD_CODE = """
import sys
import time
from pathlib import Path
from auditguard.web.file_lock import SingleInstanceLock

lock = SingleInstanceLock(Path(sys.argv[1]))
lock.acquire()
print("LOCKED", flush=True)
time.sleep(60)
"""


def test_lock_is_mutually_exclusive(tmp_path) -> None:
    lock_path = tmp_path / ".workbench.lock"
    first = SingleInstanceLock(lock_path)
    first.acquire()
    try:
        with pytest.raises(LockAlreadyHeldError):
            SingleInstanceLock(lock_path).acquire()
    finally:
        first.release()

    second = SingleInstanceLock(lock_path)
    second.acquire()
    second.release()


def test_double_acquire_on_same_instance_is_rejected(tmp_path) -> None:
    lock = SingleInstanceLock(tmp_path / ".workbench.lock")
    lock.acquire()
    try:
        with pytest.raises(LockAlreadyHeldError):
            lock.acquire()
    finally:
        lock.release()


def test_release_is_idempotent(tmp_path) -> None:
    lock = SingleInstanceLock(tmp_path / ".workbench.lock")
    lock.release()
    lock.acquire()
    lock.release()
    lock.release()


def test_context_manager_releases_lock(tmp_path) -> None:
    lock_path = tmp_path / ".workbench.lock"
    with (
        SingleInstanceLock(lock_path),
        pytest.raises(LockAlreadyHeldError),
    ):
        SingleInstanceLock(lock_path).acquire()

    with SingleInstanceLock(lock_path):
        pass


def test_lock_is_released_when_holder_process_exits(tmp_path) -> None:
    lock_path = tmp_path / ".workbench.lock"
    env = os.environ.copy()
    env["PYTHONPATH"] = (
        str(SRC_ROOT)
        + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    )
    process = subprocess.Popen(
        [sys.executable, "-c", _CHILD_CODE, str(lock_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        assert process.stdout is not None
        assert process.stdout.readline().strip() == "LOCKED"
        with pytest.raises(LockAlreadyHeldError):
            SingleInstanceLock(lock_path).acquire()
    finally:
        process.terminate()
        process.wait(timeout=15)
        if process.stdout is not None:
            process.stdout.close()
        if process.stderr is not None:
            process.stderr.close()

    deadline = time.monotonic() + 10.0
    while True:
        try:
            recovered = SingleInstanceLock(lock_path)
            recovered.acquire()
            recovered.release()
            break
        except LockAlreadyHeldError:
            if time.monotonic() > deadline:
                pytest.fail("持有进程退出后文件锁未被操作系统释放")
            time.sleep(0.1)
