"""FastAPI transport and the synthetic service policy."""
import secrets
from typing import Annotated, Literal

from fastapi import FastAPI, Header, HTTPException, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, SecretStr

from store import StoreError

SecretName = Literal["orders-db", "archive-db"]
POLICY = {
    "release-control": {"orders-db": {"create", "rotate", "revoke", "audit"},
                        "archive-db": {"create", "rotate", "revoke", "audit"}},
    "orders-worker": {"orders-db": {"read"}},
    "archive-worker": {"archive-db": {"read"}},
}
Bearer = Annotated[str | None, Header()]


class Rotation(BaseModel):
    overlap_seconds: int = Field(ge=1, le=3600)


class DatabaseRequest(BaseModel):
    version: int = Field(ge=1, le=2**31 - 1)
    password: SecretStr = Field(min_length=1, max_length=1024)


def create_app(store, tokens):
    app = FastAPI(title="Relay", docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request, _exception):
        # FastAPI's default detail includes submitted field values.
        return JSONResponse({"error": "invalid_request"}, status_code=422)

    @app.exception_handler(StoreError)
    async def store_error(_request, exception):
        return JSONResponse({"error": exception.code}, status_code=exception.status)

    def require(header, name, action):
        scheme, _, token = (header or "").partition(" ")
        actor = "unknown-service"
        if scheme.lower() == "bearer" and token.isascii():
            for service, key in tokens.items():
                if secrets.compare_digest(token, key):
                    actor = service
        allowed = POLICY.get(actor, {}).get(name, set())
        if action not in allowed:
            store.denied(actor, name)
            raise StoreError(403, "access_denied")
        return actor

    @app.post("/secrets/{name}", status_code=201)
    def create(name: SecretName, authorization: Bearer = None):
        return store.create(require(authorization, name, "create"), name)

    @app.get("/secrets/{name}")
    def read(name: SecretName, response: Response, authorization: Bearer = None):
        response.headers["Cache-Control"] = "no-store"
        return store.read(require(authorization, name, "read"), name)

    @app.post("/secrets/{name}/rotate")
    def rotate(name: SecretName, request: Rotation, authorization: Bearer = None):
        return store.rotate(require(authorization, name, "rotate"), name, request.overlap_seconds)

    @app.post("/secrets/{name}/versions/{version}/revoke")
    def revoke(name: SecretName, version: Annotated[int, Field(ge=1, le=2**31 - 1)],
               authorization: Bearer = None):
        return store.revoke(require(authorization, name, "revoke"), name, version)

    @app.get("/secrets/{name}/audit/{audit_id}")
    def lookup(name: SecretName, audit_id: str, authorization: Bearer = None):
        require(authorization, name, "audit")
        entry = store.lookup(audit_id)
        if entry["name"] != name:
            raise StoreError(404, "audit_not_found")
        return entry

    @app.get("/metrics")
    def metrics(authorization: Bearer = None):
        require(authorization, "orders-db", "audit")
        return store.metrics()

    @app.post("/synthetic-db/{name}/query")
    def database_query(name: SecretName, request: DatabaseRequest):
        accepted, audit = store.authenticate_database(name, request.version, request.password.get_secret_value())
        if not accepted:
            raise HTTPException(401, detail={"error": "authentication_failed", "audit_id": audit})
        return {"status": "ok", "audit_id": audit}

    return app
