"""Payments API for a made-up bank: send a payment, look it up, search by reference."""

import os
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from pydantic import BaseModel, Field

from payments.store import Store

MAX_PAYMENT_CENTS = 5_000_000
app = FastAPI(title="Payments")
store = Store()
bearer = HTTPBearer(auto_error=False)


class NewPayment(BaseModel):
    from_account: str = Field(min_length=4, max_length=34)
    to_account: str = Field(min_length=4, max_length=34)
    amount_cents: int = Field(gt=0)
    reference: str = Field(default="", max_length=140)


def customer(token: HTTPAuthorizationCredentials | None = Depends(bearer)):
    """The customer named in a valid signed token."""
    if token is None:
        raise HTTPException(401, "a token is required")
    try:
        claims = jwt.decode(
            token.credentials, os.environ["TOKEN_KEY"], algorithms=["HS256"]
        )
    except JWTError as error:
        raise HTTPException(401, "the token is not valid") from error
    if not claims.get("sub"):
        raise HTTPException(401, "the token names no customer")
    return claims["sub"]


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/version")
def version():
    return {"version": os.environ.get("VERSION", "dev")}


@app.post("/payments", status_code=201)
def send(
    body: NewPayment,
    who: str = Depends(customer),
    idempotency_key: str = Header(min_length=8, max_length=80),
):
    if body.from_account == body.to_account:
        raise HTTPException(422, "the two accounts are the same")
    if body.amount_cents > MAX_PAYMENT_CENTS:
        raise HTTPException(422, "over the limit for one payment")
    if store.sent_total(who) + body.amount_cents > int(os.environ["TOTAL_LIMIT_CENTS"]):
        raise HTTPException(422, "over the total limit for this customer")
    return store.add(
        body.model_dump()
        | {"id": str(uuid.uuid4()), "customer": who, "request_key": idempotency_key}
    )


@app.get("/payments/{payment_id}")
def read(payment_id: str, who: str = Depends(customer)):
    found = store.get(who, payment_id)
    if not found:
        raise HTTPException(404, "no such payment")
    return found


@app.get("/payments")
def search(reference: str = "", who: str = Depends(customer)):
    return store.search(who, reference)
