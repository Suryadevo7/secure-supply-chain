"""Integration tests against a running stack (docker compose / kind).

Run with: LEDGER_BASE_URL=http://127.0.0.1:8080 LEDGER_API_KEY=... pytest -m integration
"""

from __future__ import annotations

import os
import uuid
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

BASE_URL = os.environ.get("LEDGER_BASE_URL")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not BASE_URL, reason="LEDGER_BASE_URL not set"),
]


@pytest.fixture(scope="module")
def http() -> httpx.Client:
    key = os.environ["LEDGER_API_KEY"]
    with httpx.Client(base_url=BASE_URL, headers={"Authorization": f"Bearer {key}"}, timeout=10) as c:
        yield c


def _account(http: httpx.Client, funds: int = 0) -> str:
    acc = http.post("/v1/accounts", json={"name": "it", "currency": "EUR"}).json()["id"]
    if funds:
        r = http.post(
            "/v1/deposits",
            json={"account_id": acc, "amount_minor": funds},
            headers={"Idempotency-Key": uuid.uuid4().hex},
        )
        assert r.status_code == 201, r.text
    return acc


def test_ready(http):
    assert http.get("/readyz").json() == {"status": "ready"}


def test_unauthenticated_rejected():
    assert httpx.get(f"{BASE_URL}/v1/accounts/x", timeout=5).status_code == 401


def test_concurrent_transfers_never_overdraw(http):
    """20 parallel transfers of 100 against a balance of 1000: exactly 10 may succeed.

    Without SELECT ... FOR UPDATE this races and overdraws on PostgreSQL.
    """
    src, dst = _account(http, funds=1_000), _account(http)

    def send(_: int) -> int:
        return http.post(
            "/v1/transfers",
            json={"from_account_id": src, "to_account_id": dst, "amount_minor": 100, "currency": "EUR"},
            headers={"Idempotency-Key": uuid.uuid4().hex},
        ).status_code

    with ThreadPoolExecutor(max_workers=20) as pool:
        codes = list(pool.map(send, range(20)))

    assert codes.count(201) == 10
    assert codes.count(422) == 10
    assert http.get(f"/v1/accounts/{src}").json()["balance_minor"] == 0
    assert http.get(f"/v1/accounts/{dst}").json()["balance_minor"] == 1_000


def test_concurrent_idempotent_replays_book_once(http):
    src, dst = _account(http, funds=500), _account(http)
    key = uuid.uuid4().hex
    body = {"from_account_id": src, "to_account_id": dst, "amount_minor": 50, "currency": "EUR"}

    def send(_: int) -> tuple[int, str]:
        r = http.post("/v1/transfers", json=body, headers={"Idempotency-Key": key})
        return r.status_code, r.json().get("id", "")

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(send, range(10)))

    assert {code for code, _ in results} <= {200, 201}
    assert len({tid for _, tid in results}) == 1
    assert http.get(f"/v1/accounts/{dst}").json()["balance_minor"] == 50
