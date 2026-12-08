"""并发与单实例：测试模式可关闭文件锁，生产模式双实例冲突。"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient


def test_concurrent_test_clients_are_safe(make_app, audit_log) -> None:
    for index in range(10):
        audit_log.decision(f"EXP-CONCURRENT-{index}", status="AUTO_PASS", alerts=())

    first_app = make_app(enable_file_lock=False)
    second_app = make_app(enable_file_lock=False)

    def fetch(app) -> int:
        with TestClient(
            app, base_url="http://127.0.0.1", raise_server_exceptions=False
        ) as client:
            response = client.get(
                "/api/v1/claims?effective_status=ALL&page_size=100"
            )
            assert response.status_code == 200
            assert response.json()["total"] == 10
            return response.status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(
            pool.map(fetch, [first_app, second_app, first_app, second_app])
        )
    assert results == [200, 200, 200, 200]


def test_second_instance_cannot_hold_file_lock(make_app, log_path) -> None:
    first_app = make_app(enable_file_lock=True)
    second_app = make_app(enable_file_lock=True)

    with (
        TestClient(
            first_app, base_url="http://127.0.0.1", raise_server_exceptions=False
        ),
        pytest.raises(RuntimeError, match="单实例锁"),
        TestClient(
            second_app, base_url="http://127.0.0.1", raise_server_exceptions=False
        ),
    ):
        pass

    # 第一个实例退出后锁被释放，第二个实例可正常启动。
    with TestClient(
        second_app, base_url="http://127.0.0.1", raise_server_exceptions=False
    ) as client:
        assert client.get("/api/v1/system/status").status_code == 200
