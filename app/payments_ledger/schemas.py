"""Request/response models. Strict validation is the first line of input defence."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

# Upper bound keeps amounts well inside BIGINT and blocks absurd values.
MAX_AMOUNT_MINOR = 10**12
CURRENCY = Field(pattern=r"^[A-Z]{3}$", description="ISO-4217 code, e.g. EUR")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class AccountCreate(StrictModel):
    name: str = Field(min_length=1, max_length=100)
    currency: str = CURRENCY


class AccountOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    currency: str
    balance_minor: int
    created_at: datetime


class DepositCreate(StrictModel):
    account_id: str = Field(min_length=36, max_length=36)
    amount_minor: int = Field(gt=0, le=MAX_AMOUNT_MINOR, strict=True)


class TransferCreate(StrictModel):
    from_account_id: str = Field(min_length=36, max_length=36)
    to_account_id: str = Field(min_length=36, max_length=36)
    amount_minor: int = Field(gt=0, le=MAX_AMOUNT_MINOR, strict=True)
    currency: str = CURRENCY


class TransferOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    from_account_id: str
    to_account_id: str
    amount_minor: int
    currency: str
    created_at: datetime


class EntryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    transfer_id: str
    amount_minor: int
    created_at: datetime
