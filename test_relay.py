import asyncio
from contextlib import closing
import json
import sqlite3

import httpx
import pytest

from api import create_app
from exercise import run_rotation
from store import Store, StoreError


@pytest.fixture
def relay(tmp_path):
    current = [100.0]
    logs = []
    store = Store(tmp_path / "relay.sqlite", tmp_path / "relay.key",
                  clock=lambda: current[0], emit=logs.append)
    return store, current, logs


def test_ciphertext_at_rest(relay):
    store, _, logs = relay
    store.create("release-control", "orders-db")
    credential = store.read("orders-worker", "orders-db")
    with closing(sqlite3.connect(store.database)) as conn:
        encrypted = conn.execute("SELECT ciphertext FROM versions").fetchone()[0]
    assert credential["password"].encode() not in encrypted
    assert store.cipher.decrypt(encrypted).decode() == credential["password"]
    assert credential["password"] not in "\n".join(logs)


def test_key_permissions(tmp_path):
    key = tmp_path / "key"
    Store(tmp_path / "db", key)
    assert key.stat().st_mode & 0o777 == 0o600
    key.chmod(0o644)
    with pytest.raises(PermissionError, match="private"):
        Store(tmp_path / "db", key)


def test_overlap_deadline(relay):
    store, clock, _ = relay
    store.create("release-control", "orders-db")
    old = store.read("orders-worker", "orders-db")
    store.rotate("release-control", "orders-db", 10)
    new = store.read("orders-worker", "orders-db")
    assert old["password"] != new["password"]
    clock[0] = 109.9
    assert store.authenticate_database("orders-db", 1, old["password"])[0]
    clock[0] = 110
    assert not store.authenticate_database("orders-db", 1, old["password"])[0]
    assert store.authenticate_database("orders-db", 2, new["password"])[0]


def test_revocation_and_restart(relay):
    store, clock, logs = relay
    store.create("release-control", "orders-db")
    old = store.read("orders-worker", "orders-db")
    store.rotate("release-control", "orders-db", 30)
    clock[0] = 103
    audit_id = store.revoke("release-control", "orders-db", 1)["audit_id"]
    reopened = Store(store.database, store.database.with_name("relay.key"),
                     clock=lambda: clock[0], emit=logs.append)
    assert reopened.lookup(audit_id)["overlap_ms"] == 3000
    assert not reopened.authenticate_database("orders-db", 1, old["password"])[0]
    assert json.loads(logs[-1])["message"] == "revoked version used"
    assert reopened.metrics()["revoked_version_alerts"] == 1


def test_invalid_password_does_not_emit_stale_alert(relay):
    store, _, logs = relay
    store.create("release-control", "orders-db")
    store.rotate("release-control", "orders-db", 10)
    store.revoke("release-control", "orders-db", 1)
    assert not store.authenticate_database("orders-db", 1, "wrong-value")[0]
    assert all("revoked version used" not in row for row in logs)


def test_reject_overlapping_rotation_and_current_revocation(relay):
    store, _, _ = relay
    store.create("release-control", "orders-db")
    store.rotate("release-control", "orders-db", 10)
    with pytest.raises(StoreError, match="retire_previous_version"):
        store.rotate("release-control", "orders-db", 10)
    with pytest.raises(StoreError, match="cannot_revoke_current_version"):
        store.revoke("release-control", "orders-db", 2)
    assert store.metrics()["rotations"] == 1


def test_policy_and_sanitized_validation(relay):
    store, _, logs = relay

    async def check():
        app = create_app(store, {"release-control": "fixture-release",
                                 "orders-worker": "fixture-orders"})
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
            path = "/secrets/orders-db"
            created = await client.post(path, headers={"Authorization": "Bearer fixture-release"})
            assert created.status_code == 201
            assert (await client.get(path)).json() == {"error": "access_denied"}
            rejected = await client.post("/synthetic-db/orders-db/query", json={
                "version": "INVALID-SYNTHETIC-VALUE", "password": "UNLOGGED-FIXTURE",
            })
            assert rejected.status_code == 422 and rejected.json() == {"error": "invalid_request"}
            response = await client.get(path, headers={"Authorization": "Bearer fixture-orders"})
            assert response.headers["Cache-Control"] == "no-store"
            assert response.json()["version"] == 1
            assert "UNLOGGED-FIXTURE" not in "\n".join(logs)

    asyncio.run(check())


def test_cross_service_policy(relay):
    store, _, _ = relay
    store.create("release-control", "orders-db")

    async def check():
        app = create_app(store, {"archive-worker": "fixture-archive"})
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://relay") as client:
            denied = await client.get("/secrets/orders-db", headers={"Authorization": "Bearer fixture-archive"})
            assert denied.status_code == 403
            assert denied.json() == {"error": "access_denied"}

    asyncio.run(check())


def test_live_rotation_with_200_clients():
    result = asyncio.run(run_rotation())
    assert result["requests"] == 200 and result["auth_failures"] == 0
    assert result["overlap_requests"] == 100
    assert result["overlap_old"] == result["overlap_new"] == 50
    assert result["denied_status"] == 403 and result["stale_status"] == 401
