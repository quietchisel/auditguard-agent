"""跨平台单实例文件锁：互斥、可重入保护、释放与进程退出回收。"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from auditguard.web.app import create_app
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


def test_second_instance_lock_failure_does_not_abort_running_batch_job(
    tmp_path: Path,
) -> None:
    """D2 回归：实例 1 持锁并运行 RUNNING 批量任务时，实例 2 构造与启动失败绝不得误将 RUNNING 改写为 ABORTED。"""
    log_path = tmp_path / "audit.jsonl"
    db_path = tmp_path / "workbench.db"
    no_dist = tmp_path / "no_dist"

    app1 = create_app(
        log_path=log_path,
        db_path=db_path,
        dist_dir=no_dist,
        enable_file_lock=True,
    )
    with TestClient(app1, base_url="http://127.0.0.1:8000"):
        # 在实例 1 持锁运行期间写入一条 RUNNING 状态的 batch_jobs 记录
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                """
                INSERT INTO batch_jobs (
                    job_id, status, mode, fault_injection, dataset_sha256,
                    checkpoint_schema_version, planned_count, completed_count,
                    consecutive_llm_errors, aborted_at_case_id, abort_reason,
                    resume_count, checkpoint_json, latest_metrics_json, report_id,
                    error_message, created_at_utc, updated_at_utc, finished_at_utc
                ) VALUES (
                    'job-active-1', 'RUNNING', 'mock', 'none', 'sha256-active',
                    1, 10, 3, 0, NULL, NULL, 0, '{}', NULL, NULL, NULL,
                    '2026-06-01T10:00:00Z', '2026-06-01T10:01:00Z', NULL
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

        # 实例 2 构造 app 并尝试触发 lifespan 启动
        app2 = create_app(
            log_path=log_path,
            db_path=db_path,
            dist_dir=no_dist,
            enable_file_lock=True,
        )
        with (
            pytest.raises(RuntimeError, match="单实例锁已被占用") as exc_info,
            TestClient(app2, base_url="http://127.0.0.1:8000"),
        ):
            pass
        assert isinstance(exc_info.value.__cause__, LockAlreadyHeldError)

        # 验证实例 1 的 RUNNING 任务丝毫未受影响
        verify_conn = sqlite3.connect(str(db_path))
        verify_conn.row_factory = sqlite3.Row
        try:
            row = verify_conn.execute(
                "SELECT status, abort_reason FROM batch_jobs WHERE job_id = 'job-active-1'"
            ).fetchone()
            assert row is not None
            assert row["status"] == "RUNNING"
            assert row["abort_reason"] is None
        finally:
            verify_conn.close()
