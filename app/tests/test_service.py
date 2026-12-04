from __future__ import annotations

import pytest

from payments_ledger import service
from payments_ledger.config import get_settings


def test_ledger_always_balances(database):
    database.create_all()
    with database.sessionmaker() as s:
        a = service.create_account(s, "a", "EUR")
        b = service.create_account(s, "b", "EUR")
        service.deposit(s, idempotency_key="dep-00001", account_id=a.id, amount_minor=1_000)
        for i in range(10):
            service.transfer(
                s,
                idempotency_key=f"tx-{i:06d}",
                from_account_id=a.id,
                to_account_id=b.id,
                amount_minor=37,
                currency="EUR",
            )
        assert service.balance_of(s, a.id) == 1_000 - 370
        assert service.balance_of(s, b.id) == 370
        assert service.trial_balance(s) == 0


def test_transfer_unknown_account(database):
    database.create_all()
    with database.sessionmaker() as s:
        a = service.create_account(s, "a", "EUR")
        with pytest.raises(service.NotFoundError):
            service.transfer(
                s,
                idempotency_key="tx-unknown",
                from_account_id=a.id,
                to_account_id="00000000-0000-0000-0000-000000000000",
                amount_minor=1,
                currency="EUR",
            )


def test_settings_require_strong_api_key(monkeypatch):
    get_settings.cache_clear()
    monkeypatch.setenv("LEDGER_API_KEY", "short")
    with pytest.raises(RuntimeError):
        get_settings()
    monkeypatch.setenv("LEDGER_API_KEY", "a" * 32)
    monkeypatch.setenv("LEDGER_ENABLE_DOCS", "true")
    get_settings.cache_clear()
    s = get_settings()
    assert s.enable_docs is True
    assert s.port == 8080
    get_settings.cache_clear()
