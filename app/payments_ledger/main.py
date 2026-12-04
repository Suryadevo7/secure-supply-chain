"""HTTP layer: routes, auth, security headers and the app factory."""

from __future__ import annotations

import hmac
from collections.abc import Awaitable, Callable, Iterator
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from payments_ledger import __version__, service
from payments_ledger.config import Settings, get_settings
from payments_ledger.db import Database
from payments_ledger.schemas import (
    AccountCreate,
    AccountOut,
    DepositCreate,
    EntryOut,
    TransferCreate,
    TransferOut,
)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
}


# --- dependencies --------------------------------------------------------------


def get_session(request: Request) -> Iterator[Session]:
    yield from request.app.state.db.session()


def require_api_key(request: Request, authorization: Annotated[str | None, Header()] = None) -> None:
    expected: str = request.app.state.settings.api_key
    scheme, _, token = (authorization or "").partition(" ")
    # Constant-time comparison prevents timing side channels on the key.
    if scheme.lower() != "bearer" or not hmac.compare_digest(token.encode(), expected.encode()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid or missing API key",
            headers={"WWW-Authenticate": "Bearer"},
        )


SessionDep = Annotated[Session, Depends(get_session)]
IdempotencyKey = Annotated[
    str, Header(alias="Idempotency-Key", min_length=8, max_length=128, pattern=r"^[A-Za-z0-9_\-]+$")
]

ops = APIRouter(tags=["ops"])
api = APIRouter(prefix="/v1", dependencies=[Depends(require_api_key)], tags=["ledger"])


# --- ops -----------------------------------------------------------------------


@ops.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@ops.get("/readyz")
def readyz(session: SessionDep) -> dict[str, str]:
    session.execute(text("SELECT 1"))
    return {"status": "ready"}


# --- ledger ----------------------------------------------------------------------


def _account_out(session: Session, account_id: str) -> AccountOut:
    acc = service.get_account(session, account_id)
    return AccountOut(
        id=acc.id,
        name=acc.name,
        currency=acc.currency,
        balance_minor=service.balance_of(session, acc.id),
        created_at=acc.created_at,
    )


@api.post("/accounts", status_code=201, response_model=AccountOut)
def create_account(body: AccountCreate, session: SessionDep) -> AccountOut:
    acc = service.create_account(session, body.name, body.currency)
    return _account_out(session, acc.id)


@api.get("/accounts/{account_id}", response_model=AccountOut)
def get_account(account_id: str, session: SessionDep) -> AccountOut:
    return _account_out(session, account_id)


@api.get("/accounts/{account_id}/entries", response_model=list[EntryOut])
def list_entries(
    account_id: str, session: SessionDep, limit: Annotated[int, Query(ge=1, le=500)] = 100
) -> list[EntryOut]:
    return [EntryOut.model_validate(e) for e in service.entries_for(session, account_id, limit)]


@api.post("/deposits", status_code=201, response_model=TransferOut)
def create_deposit(
    body: DepositCreate, session: SessionDep, idempotency_key: IdempotencyKey, response: Response
) -> TransferOut:
    tx, created = service.deposit(
        session, idempotency_key=idempotency_key, account_id=body.account_id, amount_minor=body.amount_minor
    )
    if not created:
        response.status_code = status.HTTP_200_OK
    return TransferOut.model_validate(tx)


@api.post("/transfers", status_code=201, response_model=TransferOut)
def create_transfer(
    body: TransferCreate, session: SessionDep, idempotency_key: IdempotencyKey, response: Response
) -> TransferOut:
    # Customer accounts only: system accounts are hidden behind get_account.
    service.get_account(session, body.from_account_id)
    service.get_account(session, body.to_account_id)
    tx, created = service.transfer(
        session,
        idempotency_key=idempotency_key,
        from_account_id=body.from_account_id,
        to_account_id=body.to_account_id,
        amount_minor=body.amount_minor,
        currency=body.currency,
    )
    if not created:
        response.status_code = status.HTTP_200_OK
    return TransferOut.model_validate(tx)


# --- app ---------------------------------------------------------------------------


async def _security_headers(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    response = await call_next(request)
    response.headers.update(SECURITY_HEADERS)
    return response


async def _ledger_error(_: Request, exc: Exception) -> JSONResponse:
    code = exc.status_code if isinstance(exc, service.LedgerError) else 400
    return JSONResponse(status_code=code, content={"detail": str(exc)})


def create_app(settings: Settings | None = None, database: Database | None = None) -> FastAPI:
    settings = settings or get_settings()
    db = database or Database(settings.database_url)
    db.create_all()

    app = FastAPI(
        title="payments-ledger",
        version=__version__,
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
    )
    app.state.db = db
    app.state.settings = settings
    app.middleware("http")(_security_headers)
    app.add_exception_handler(service.LedgerError, _ledger_error)
    app.include_router(ops)
    app.include_router(api)
    return app
