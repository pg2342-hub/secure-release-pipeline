import os
import uuid

import pytest
from fastapi.testclient import TestClient
from jose import jwt

from payments.app import app

client = TestClient(app)


def login(name="ada", key=None):
    token = jwt.encode({"sub": name}, key or os.environ["TOKEN_KEY"], algorithm="HS256")
    return {"Authorization": f"Bearer {token}"}


def send(name="ada", request_key=None, **changes):
    body = {
        "from_account": "GB-1001",
        "to_account": "GB-2002",
        "amount_cents": 12_50,
        "reference": "rent",
    } | changes
    headers = login(name) | {"Idempotency-Key": request_key or str(uuid.uuid4())}
    return client.post("/payments", json=body, headers=headers)


def test_health_and_version():
    assert client.get("/healthz").json() == {"status": "ok"}
    assert "version" in client.get("/version").json()


def test_send_and_read_a_payment():
    sent = send()
    assert sent.status_code == 201
    found = client.get(f"/payments/{sent.json()['id']}", headers=login())
    assert found.json() == sent.json()


def test_a_repeated_request_pays_once():
    key = str(uuid.uuid4())
    assert send(request_key=key).json()["id"] == send(request_key=key).json()["id"]


@pytest.mark.parametrize(
    "changes",
    [{"amount_cents": 0}, {"amount_cents": 5_000_001}, {"to_account": "GB-1001"}],
)
def test_refuses_a_bad_payment(changes):
    assert send(**changes).status_code == 422


def test_needs_a_token():
    assert client.get("/payments").status_code == 401


def test_refuses_a_token_signed_with_another_key():
    bad = login(key="some-other-key-0123456789abcdefghij")
    assert client.get("/payments", headers=bad).status_code == 401


def test_one_customer_cannot_read_anothers_payment():
    sent = send(name="ada").json()
    assert (
        client.get(f"/payments/{sent['id']}", headers=login("bob")).status_code == 404
    )


def test_search_by_reference():
    send(name="cy", reference="invoice 42")
    send(name="cy", reference="rent")
    found = client.get("/payments?reference=invoice", headers=login("cy")).json()
    assert [p["reference"] for p in found] == ["invoice 42"]


def test_search_treats_code_as_text():
    send(name="dee", reference="private")
    trick = {"reference": "' OR 1=1 --"}
    assert client.get("/payments", params=trick, headers=login("eve")).json() == []


def test_refuses_a_payment_over_the_total_limit():
    assert send(name="flo", amount_cents=4_000_000).status_code == 201
    assert send(name="flo", amount_cents=2_000_001).status_code == 422
