"""Ledger business rules, independent of HTTP."""

from __future__ import annotations

import hashlib
import json

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from payments_ledger.models import Account, Entry, Transfer


class LedgerError(Exception):
    status_code = 400


class NotFoundError(LedgerError):
    status_code = 404


class ConflictError(LedgerError):
    status_code = 409


class InsufficientFundsError(LedgerError):
    status_code = 422


def balance_of(session: Session, account_id: str) -> int:
    stmt = select(func.coalesce(func.sum(Entry.amount_minor), 0)).where(Entry.account_id == account_id)
    return int(session.execute(stmt).scalar_one())


def create_account(session: Session, name: str, currency: str) -> Account:
    account = Account(name=name, currency=currency, allow_negative=False)
    session.add(account)
    session.commit()
    return account


def get_account(session: Session, account_id: str) -> Account:
    account = session.get(Account, account_id)
    if account is None or account.allow_negative:
        # System accounts are not exposed through the public API.
        raise NotFoundError("account not found")
    return account


def settlement_account(session: Session, currency: str) -> Account:
    """Per-currency system account that represents money entering from outside."""
    name = f"external-settlement-{currency}"
    stmt = select(Account).where(Account.name == name, Account.allow_negative.is_(True))
    account = session.execute(stmt).scalar_one_or_none()
    if account is None:
        account = Account(name=name, currency=currency, allow_negative=True)
        session.add(account)
        session.flush()
    return account


def _request_hash(**fields: object) -> str:
    return hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()


def transfer(
    session: Session,
    *,
    idempotency_key: str,
    from_account_id: str,
    to_account_id: str,
    amount_minor: int,
    currency: str,
) -> tuple[Transfer, bool]:
    """Move money atomically. Returns (transfer, created).

    Replaying the same Idempotency-Key with the same body returns the original
    transfer; reusing it with a different body is a 409.
    """
    req_hash = _request_hash(f=from_account_id, t=to_account_id, a=amount_minor, c=currency)
    existing = session.execute(
        select(Transfer).where(Transfer.idempotency_key == idempotency_key)
    ).scalar_one_or_none()
    if existing is not None:
        if existing.request_hash != req_hash:
            raise ConflictError("Idempotency-Key reused with a different request")
        return existing, False

    if from_account_id == to_account_id:
        raise LedgerError("cannot transfer to the same account")

    # Lock both rows in a stable order to avoid deadlocks (no-op on SQLite).
    ids = sorted({from_account_id, to_account_id})
    rows = session.execute(
        select(Account).where(Account.id.in_(ids)).order_by(Account.id).with_for_update()
    ).scalars()
    accounts = {a.id: a for a in rows}
    if len(accounts) != 2:
        raise NotFoundError("account not found")
    src, dst = accounts[from_account_id], accounts[to_account_id]
    if src.currency != currency or dst.currency != currency:
        raise LedgerError("currency mismatch")
    if not src.allow_negative and balance_of(session, src.id) < amount_minor:
        raise InsufficientFundsError("insufficient funds")

    tx = Transfer(
        idempotency_key=idempotency_key,
        request_hash=req_hash,
        from_account_id=src.id,
        to_account_id=dst.id,
        amount_minor=amount_minor,
        currency=currency,
    )
    try:
        session.add(tx)
        session.flush()  # the unique idempotency_key constraint fires here
        session.add_all(
            [
                Entry(transfer_id=tx.id, account_id=src.id, amount_minor=-amount_minor),
                Entry(transfer_id=tx.id, account_id=dst.id, amount_minor=amount_minor),
            ]
        )
        session.commit()
    except IntegrityError as exc:  # concurrent request with the same key won the race
        session.rollback()
        winner = session.execute(
            select(Transfer).where(Transfer.idempotency_key == idempotency_key)
        ).scalar_one_or_none()
        if winner is None or winner.request_hash != req_hash:
            raise ConflictError("Idempotency-Key reused with a different request") from exc
        return winner, False
    return tx, True


def deposit(
    session: Session, *, idempotency_key: str, account_id: str, amount_minor: int
) -> tuple[Transfer, bool]:
    account = get_account(session, account_id)
    source = settlement_account(session, account.currency)
    return transfer(
        session,
        idempotency_key=idempotency_key,
        from_account_id=source.id,
        to_account_id=account.id,
        amount_minor=amount_minor,
        currency=account.currency,
    )


def entries_for(session: Session, account_id: str, limit: int) -> list[Entry]:
    get_account(session, account_id)
    stmt = (
        select(Entry)
        .where(Entry.account_id == account_id)
        .order_by(Entry.created_at.desc(), Entry.id)
        .limit(limit)
    )
    return list(session.execute(stmt).scalars())


def trial_balance(session: Session) -> int:
    """Sum of all entries; must always be exactly zero in a double-entry ledger."""
    return int(session.execute(select(func.coalesce(func.sum(Entry.amount_minor), 0))).scalar_one())
