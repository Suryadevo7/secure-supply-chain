# Semgrep rule tests for ledger.yml (not imported by the app).
# ruff: noqa
import hmac

from fastapi import FastAPI
from pydantic import BaseModel
from sqlalchemy import text


class Bad(BaseModel):
    # ruleid: money-as-float
    amount: float = 0.0
    # ruleid: money-as-float
    balance_eur: float


class Good(BaseModel):
    # ok: money-as-float
    amount_minor: int = 0
    # ok: money-as-float
    ratio: float = 0.5


def check(api_key: str, provided: str) -> bool:
    # ruleid: secret-compared-with-equals
    if api_key == provided:
        return True
    # ok: secret-compared-with-equals
    return hmac.compare_digest(api_key.encode(), provided.encode())


def query(session, name: str):
    # ruleid: sqlalchemy-text-injection
    session.execute(text(f"SELECT * FROM accounts WHERE name = '{name}'"))
    # ruleid: sqlalchemy-text-injection
    session.execute(text("SELECT * FROM accounts WHERE name = '" + name + "'"))
    # ok: sqlalchemy-text-injection
    session.execute(text("SELECT * FROM accounts WHERE name = :n").bindparams(n=name))


# ruleid: fastapi-debug-enabled
app = FastAPI(title="x", debug=True)
# ok: fastapi-debug-enabled
app2 = FastAPI(title="x")
