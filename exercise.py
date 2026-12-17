"""Run the synthetic workload through a real loopback HTTP server."""
import asyncio
from contextlib import asynccontextmanager
import json
import secrets
import socket
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
import uvicorn

from api import POLICY, create_app
from store import Store


@asynccontextmanager
async def loopback(app):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="error"))
        task = asyncio.create_task(server.serve(sockets=[listener]))
        try:
            async with asyncio.timeout(5):
                while not server.started:
                    if task.done():
                        task.result()
                        raise RuntimeError("HTTP server stopped during startup")
                    await asyncio.sleep(0.01)
            yield f"http://127.0.0.1:{port}"
        finally:
            server.should_exit = True
            await task


async def run_rotation():
    with TemporaryDirectory() as folder:
        root = Path(folder)
        logs = []
        tokens = {service: secrets.token_urlsafe(32) for service in POLICY}
        store = Store(root / "relay.sqlite", root / "relay.key", emit=logs.append)
        app = create_app(store, tokens)
        route = "/secrets/orders-db"

        def bearer(actor):
            return {"Authorization": f"Bearer {tokens[actor]}"}

        operator = bearer("release-control")
        consumer = bearer("orders-worker")
        other_service = bearer("archive-worker")
        async with loopback(app) as url, httpx.AsyncClient(
            base_url=url, trust_env=False, timeout=20,
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=100),
        ) as client:
            (await client.post(route, headers=operator)).raise_for_status()
            old = (await client.get(route, headers=consumer)).raise_for_status().json()

            async def query(credential):
                return await client.post("/synthetic-db/orders-db/query", json={
                    "version": credential["version"], "password": credential["password"],
                })

            # All client tasks exist before rotation. Release each cohort
            # together when its consumer observes the corresponding state.
            stages = [asyncio.Future() for _ in range(4)]

            async def request(credential_ready):
                return await query(await credential_ready)

            async with asyncio.TaskGroup() as clients:
                groups = [[clients.create_task(request(stage)) for _ in range(50)] for stage in stages]
                stages[0].set_result(old)
                first = await asyncio.gather(*groups[0])
                rotate = (await client.post(f"{route}/rotate", headers=operator, json={
                    "overlap_seconds": 60,
                })).raise_for_status().json()
                new = (await client.get(route, headers=consumer)).raise_for_status().json()
                stages[1].set_result(old)
                stages[2].set_result(new)
                overlap = await asyncio.gather(*groups[1], *groups[2])
                (await client.post(f"{route}/versions/{old['version']}/revoke",
                                   headers=operator)).raise_for_status()
                stages[3].set_result(new)
                last = await asyncio.gather(*groups[3])

            batch = first + overlap + last
            failures = sum(not response.is_success for response in batch)
            denied = await client.get(route, headers=other_service)
            stale = await query(old)
            metrics = (await client.get("/metrics", headers=operator)).raise_for_status().json()
            record = (await client.get(f"{route}/audit/{rotate['audit_id']}",
                                       headers=operator)).raise_for_status().json()
            alerts = [json.loads(line) for line in logs if '"level": "alert"' in line]
            assert len({result.json()["audit_id"] for result in batch}) == len(batch)
            assert all(credential["password"] not in "\n".join(logs)
                       for credential in (old, new))
            assert record["event"] == "rotate" and record["outcome"] == "overlap_started"
            assert denied.status_code == 403 and denied.json() == {"error": "access_denied"}
            assert stale.status_code == 401 and len(alerts) == 1
            assert alerts[0]["audit_id"] == stale.json()["detail"]["audit_id"]
            assert metrics["rotations"] == 1 and metrics["failed_accesses"] == 2
            assert metrics["revoked_version_alerts"] == 1
            return {
                "requests": len(batch), "auth_failures": failures,
                "overlap_requests": len(overlap),
                "overlap_old": len(groups[1]), "overlap_new": len(groups[2]),
                "denied_status": denied.status_code, "stale_status": stale.status_code,
                "revoked_version": alerts[0]["version"], "metrics": metrics,
            }


def main():
    result = asyncio.run(run_rotation())
    print(f"requests: {result['requests']}, auth failures: {result['auth_failures']}")
    print(f"requests during overlap: {result['overlap_requests']} "
          f"({result['overlap_old']} on v1, {result['overlap_new']} on v2)")
    print(f"denied access: HTTP {result['denied_status']}")
    print(f"ALERT: revoked version used (v{result['revoked_version']}, HTTP {result['stale_status']})")
    for name, value in result["metrics"].items():
        print(f"{name}: {value}")
    assert result["requests"] == 200 and result["auth_failures"] == 0


if __name__ == "__main__":
    main()
