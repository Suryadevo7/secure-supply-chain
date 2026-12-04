from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator

import pytest
from fastapi.testclient import TestClient

from payments_ledger.config import Settings
from payments_ledger.db import Database
from payments_ledger.main import create_app

API_KEY = "test-key-" + "x" * 16  # gitleaks:allow (test fixture, not a secret)


@pytest.fixture
def settings() -> Settings:
    return Settings(
        database_url="sqlite+pysqlite:///:memory:",
        api_key=API_KEY,
        enable_docs=False,
        host="127.0.0.1",
        port=8080,
    )


@pytest.fixture
def database(settings: Settings) -> Iterator[Database]:
    db = Database(settings.database_url)
    yield db
    db.engine.dispose()


@pytest.fixture
def client(settings: Settings, database: Database) -> Iterator[TestClient]:
    app = create_app(settings, database)
    with TestClient(app, headers={"Authorization": f"Bearer {API_KEY}"}) as c:
        yield c


@pytest.fixture
def anon_client(settings: Settings, database: Database) -> Iterator[TestClient]:
    with TestClient(create_app(settings, database)) as c:
        yield c


@pytest.fixture
def new_account(client: TestClient) -> Callable[..., dict]:
    def _make(name: str = "alice", currency: str = "EUR", funds: int = 0) -> dict:
        r = client.post("/v1/accounts", json={"name": name, "currency": currency})
        assert r.status_code == 201, r.text
        acc = r.json()
        if funds:
            d = client.post(
                "/v1/deposits",
                json={"account_id": acc["id"], "amount_minor": funds},
                headers={"Idempotency-Key": uuid.uuid4().hex},
            )
            assert d.status_code == 201, d.text
        return acc

    return _make
