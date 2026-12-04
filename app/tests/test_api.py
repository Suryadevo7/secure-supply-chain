from __future__ import annotations

import uuid

import pytest

from payments_ledger.main import SECURITY_HEADERS


def key() -> dict[str, str]:
    return {"Idempotency-Key": uuid.uuid4().hex}


def balance(client, account_id: str) -> int:
    return client.get(f"/v1/accounts/{account_id}").json()["balance_minor"]


# --- ops & hardening -------------------------------------------------------


def test_healthz_is_public(anon_client):
    r = anon_client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_readyz_checks_database(anon_client):
    assert anon_client.get("/readyz").json() == {"status": "ready"}


def test_security_headers_present_on_every_response(anon_client):
    for path in ("/healthz", "/v1/accounts/x", "/does-not-exist"):
        r = anon_client.get(path)
        for header, value in SECURITY_HEADERS.items():
            assert r.headers[header] == value, (path, header)


def test_no_server_banner(anon_client):
    assert "server" not in {h.lower() for h in anon_client.get("/healthz").headers}


def test_docs_disabled_by_default(anon_client):
    assert anon_client.get("/docs").status_code == 404
    assert anon_client.get("/openapi.json").status_code == 404


# --- authn -------------------------------------------------------------------


@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Bearer wrong-key-wrong-key"}, {"Authorization": "Basic abc"}],
)
def test_api_requires_valid_bearer_key(anon_client, headers):
    r = anon_client.post("/v1/accounts", json={"name": "a", "currency": "EUR"}, headers=headers)
    assert r.status_code == 401
    assert r.headers["WWW-Authenticate"] == "Bearer"


# --- accounts ----------------------------------------------------------------


def test_create_and_get_account(client):
    r = client.post("/v1/accounts", json={"name": "alice", "currency": "EUR"})
    assert r.status_code == 201
    body = r.json()
    assert body["balance_minor"] == 0
    assert client.get(f"/v1/accounts/{body['id']}").json()["name"] == "alice"


@pytest.mark.parametrize(
    "payload",
    [
        {"name": "a", "currency": "eur"},
        {"name": "a", "currency": "EURO"},
        {"name": "", "currency": "EUR"},
        {"name": "a" * 101, "currency": "EUR"},
        {"name": "a", "currency": "EUR", "allow_negative": True},  # mass assignment
    ],
)
def test_account_validation(client, payload):
    assert client.post("/v1/accounts", json=payload).status_code == 422


def test_unknown_account_is_404(client):
    assert client.get(f"/v1/accounts/{uuid.uuid4()}").status_code == 404


# --- deposits & transfers ------------------------------------------------------


def test_deposit_credits_account(client, new_account):
    acc = new_account(funds=5_000)
    assert balance(client, acc["id"]) == 5_000


def test_transfer_moves_money(client, new_account):
    a, b = new_account("a", funds=10_000), new_account("b")
    r = client.post(
        "/v1/transfers",
        json={"from_account_id": a["id"], "to_account_id": b["id"], "amount_minor": 2_500, "currency": "EUR"},
        headers=key(),
    )
    assert r.status_code == 201, r.text
    assert balance(client, a["id"]) == 7_500
    assert balance(client, b["id"]) == 2_500
    entries = client.get(f"/v1/accounts/{b['id']}/entries").json()
    assert [e["amount_minor"] for e in entries] == [2_500]


def test_transfer_is_idempotent(client, new_account):
    a, b = new_account("a", funds=10_000), new_account("b")
    body = {"from_account_id": a["id"], "to_account_id": b["id"], "amount_minor": 100, "currency": "EUR"}
    h = key()
    first = client.post("/v1/transfers", json=body, headers=h)
    replay = client.post("/v1/transfers", json=body, headers=h)
    assert first.status_code == 201
    assert replay.status_code == 200
    assert first.json()["id"] == replay.json()["id"]
    assert balance(client, a["id"]) == 9_900


def test_idempotency_key_reuse_with_different_body_conflicts(client, new_account):
    a, b = new_account("a", funds=10_000), new_account("b")
    h = key()
    body = {"from_account_id": a["id"], "to_account_id": b["id"], "amount_minor": 100, "currency": "EUR"}
    assert client.post("/v1/transfers", json=body, headers=h).status_code == 201
    body["amount_minor"] = 999
    assert client.post("/v1/transfers", json=body, headers=h).status_code == 409


def test_deposit_replay_is_idempotent(client, new_account):
    acc = new_account()
    h = key()
    body = {"account_id": acc["id"], "amount_minor": 300}
    assert client.post("/v1/deposits", json=body, headers=h).status_code == 201
    assert client.post("/v1/deposits", json=body, headers=h).status_code == 200
    assert balance(client, acc["id"]) == 300


def test_insufficient_funds_rejected(client, new_account):
    a, b = new_account("a", funds=100), new_account("b")
    r = client.post(
        "/v1/transfers",
        json={"from_account_id": a["id"], "to_account_id": b["id"], "amount_minor": 101, "currency": "EUR"},
        headers=key(),
    )
    assert r.status_code == 422
    assert balance(client, a["id"]) == 100


def test_currency_mismatch_rejected(client, new_account):
    a, b = new_account("a", "EUR", funds=100), new_account("b", "USD")
    r = client.post(
        "/v1/transfers",
        json={"from_account_id": a["id"], "to_account_id": b["id"], "amount_minor": 1, "currency": "EUR"},
        headers=key(),
    )
    assert r.status_code == 400


def test_self_transfer_rejected(client, new_account):
    a = new_account(funds=100)
    r = client.post(
        "/v1/transfers",
        json={"from_account_id": a["id"], "to_account_id": a["id"], "amount_minor": 1, "currency": "EUR"},
        headers=key(),
    )
    assert r.status_code == 400


@pytest.mark.parametrize("amount", [0, -1, 10**12 + 1, 1.5, "100"])
def test_amount_validation(client, new_account, amount):
    a, b = new_account("a", funds=100), new_account("b")
    r = client.post(
        "/v1/transfers",
        json={
            "from_account_id": a["id"],
            "to_account_id": b["id"],
            "amount_minor": amount,
            "currency": "EUR",
        },
        headers=key(),
    )
    assert r.status_code == 422


@pytest.mark.parametrize("bad_key", [None, "short", "has spaces in it", "x" * 129, "drop';--"])
def test_idempotency_key_required_and_validated(client, new_account, bad_key):
    a, b = new_account("a", funds=100), new_account("b")
    headers = {} if bad_key is None else {"Idempotency-Key": bad_key}
    r = client.post(
        "/v1/transfers",
        json={"from_account_id": a["id"], "to_account_id": b["id"], "amount_minor": 1, "currency": "EUR"},
        headers=headers,
    )
    assert r.status_code == 422


def test_system_settlement_account_not_reachable(client, database, new_account):
    """The negative-balance settlement account must not be usable as a transfer source."""
    from payments_ledger import service

    acc = new_account(funds=1)
    with database.sessionmaker() as s:
        settlement_id = service.settlement_account(s, "EUR").id
    assert client.get(f"/v1/accounts/{settlement_id}").status_code == 404
    r = client.post(
        "/v1/transfers",
        json={
            "from_account_id": settlement_id,
            "to_account_id": acc["id"],
            "amount_minor": 10**6,
            "currency": "EUR",
        },
        headers=key(),
    )
    assert r.status_code == 404


def test_entries_limit_validated(client, new_account):
    acc = new_account()
    assert client.get(f"/v1/accounts/{acc['id']}/entries?limit=0").status_code == 422
    assert client.get(f"/v1/accounts/{acc['id']}/entries?limit=501").status_code == 422
