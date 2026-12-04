"""HTTP layer: FastAPI app factory, auth, security headers."""

from __future__ import annotations

import hmac
from collections.abc import Awaitable, Callable, Iterator
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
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


def get_session(request: Request) -> Iterator[Session]:
    yield from request.app.state.db.session()


SessionDep = Annotated[Session, Depends(get_session)]

IdempotencyKey = Annotated[
    str, Header(alias="Idempotency-Key", min_length=8, max_length=128, pattern=r"^[A-Za-z0-9_\-]+$")
]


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

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        return response

    @app.exception_handler(service.LedgerError)
    async def ledger_error(_: Request, exc: service.LedgerError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"detail": str(exc)})

    def require_api_key(authorization: Annotated[str | None, Header()] = None) -> None:
        scheme, _, token = (authorization or "").partition(" ")
        # Constant-time comparison prevents timing side channels on the key.
        if scheme.lower() != "bearer" or not hmac.compare_digest(token.encode(), settings.api_key.encode()):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="invalid or missing API key",
                headers={"WWW-Authenticate": "Bearer"},
            )

    auth = [Depends(require_api_key)]

    @app.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", tags=["ops"])
    def readyz(session: SessionDep) -> dict[str, str]:
        session.execute(text("SELECT 1"))
        return {"status": "ready"}

    def _account_out(session: Session, account_id: str) -> AccountOut:
        acc = service.get_account(session, account_id)
        return AccountOut(
            id=acc.id,
            name=acc.name,
            currency=acc.currency,
            balance_minor=service.balance_of(session, acc.id),
            created_at=acc.created_at,
        )

    @app.post("/v1/accounts", status_code=201, dependencies=auth, response_model=AccountOut)
    def create_account(body: AccountCreate, session: SessionDep) -> AccountOut:
        acc = service.create_account(session, body.name, body.currency)
        return _account_out(session, acc.id)

    @app.get("/v1/accounts/{account_id}", dependencies=auth, response_model=AccountOut)
    def get_account(account_id: str, session: SessionDep) -> AccountOut:
        return _account_out(session, account_id)

    @app.get("/v1/accounts/{account_id}/entries", dependencies=auth, response_model=list[EntryOut])
    def list_entries(
        account_id: str, session: SessionDep, limit: Annotated[int, Query(ge=1, le=500)] = 100
    ) -> list[EntryOut]:
        return [EntryOut.model_validate(e) for e in service.entries_for(session, account_id, limit)]

    @app.post("/v1/deposits", status_code=201, dependencies=auth, response_model=TransferOut)
    def create_deposit(
        body: DepositCreate,
        session: SessionDep,
        idempotency_key: IdempotencyKey,
        response: Response,
    ) -> TransferOut:
        tx, created = service.deposit(
            session,
            idempotency_key=idempotency_key,
            account_id=body.account_id,
            amount_minor=body.amount_minor,
        )
        if not created:
            response.status_code = status.HTTP_200_OK
        return TransferOut.model_validate(tx)

    @app.post("/v1/transfers", status_code=201, dependencies=auth, response_model=TransferOut)
    def create_transfer(
        body: TransferCreate,
        session: SessionDep,
        idempotency_key: IdempotencyKey,
        response: Response,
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

    return app
