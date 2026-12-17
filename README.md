# Relay · zero-downtime secret rotation

**25-second walkthrough:** https://youtu.be/qbNovhEs_QQ

## What the posting asks for

The IAM Software Engineer I role describes building services that store credentials, rotate them and control application access. It also calls for REST APIs, automated unit and integration tests, CI/CD familiarity and production support with logs, metrics and alerts. Relay is an independent prototype built with synthetic services and credentials. [Employer posting](https://careers.nike.com/software-engineer-i/job/R-99041)

## Here it is working

With Python 3.14, run:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
sh demo.sh
```

The command runs pytest and a separate live loopback replay. The recorded run passed **9 tests** and completed **200 workload requests with zero auth failures**. Of those, **100** ran during the overlap, split evenly between the old and new passwords. The workload launches all client tasks and releases them in cohorts so it can verify traffic before rotation, during overlap and after revocation. Two deliberate probes outside the workload produced an HTTP 403 cross-service denial and an HTTP 401 for the revoked password. The latter emitted a structured alert. [Recorded output](results.txt)

- **Lifecycle.** Create a secret and let the authorized service read the current version. Rotation publishes a replacement and sets a deadline for the old version in one SQLite transaction. A cached old password keeps working until revocation or the deadline. The demo switches consumers before revoking the old version.
- **Controls.** The explicit policy grants each reader access to its own database secret and gives the release operator write and audit access. Fernet encrypts the stored value using a private local key file. Successful reads return the value with `Cache-Control: no-store`. The audit records and error handlers omit credentials.
- **Operations.** Each decision writes a structured audit event. An operator can resolve an audit ID and read counters and completed overlap duration. The fake database verifies the actual submitted password against the recorded version and validity window. The GitHub Actions workflow runs pytest on pushes and pull requests.

Start the code review with `exercise.py` for the actual workload, then follow `api.py` into `store.py`. The core routes are `POST /secrets/{name}`, `GET /secrets/{name}`, `POST /secrets/{name}/rotate`, `POST /secrets/{name}/versions/{version}/revoke`, and `GET /secrets/{name}/audit/{audit_id}`. `GET /metrics` exposes the counters to the operator.

## What I'd do next on your team

I’d agree on the cutover and recovery contract with service owners, then test a staged rotation through a real database adapter. I’d define how consumers acknowledge the new credential, what triggers a rollback, and who gets paged when stale versions remain in use.

Relay uses a local key file, single-node SQLite and an in-process identity policy. The synthetic database shares Relay’s version state, so this demo measures local handoff behavior. Production would need a managed key lifecycle, workload identity, protected transport, independently applied credentials and cross-node recovery. No managed cloud secret storage or cloud deployment was used.
