# Foil Python Library

![Preview](https://img.shields.io/badge/status-preview-111827)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-0f766e.svg)

The Foil Python library provides convenient access to the Foil API from applications written in Python. It includes a synchronous client for Sessions, Fingerprints, Organizations, Organization API key management, webhook endpoints, and sealed token verification.

The library also provides:

- a fast configuration path using `FOIL_SECRET_KEY`
- iterator helpers for cursor-based pagination
- structured API errors and built-in sealed token verification
- webhook endpoint management, test sends, event delivery history, and webhook signature verification

## Documentation

See the [Foil docs](https://usefoil.com/docs) and [API reference](https://usefoil.com/docs/api-reference/introduction).

## Installation

You don't need this source code unless you want to modify the package. If you just want to use the package, run:

```bash
pip install foil-server
```

## Requirements

- Python 3.10+

## Usage

Use `FOIL_SECRET_KEY` or `secret_key=...`:

```python
from foil_server import Foil

client = Foil(secret_key="sk_live_...")

page = client.sessions.list(verdict="bot", limit=25, client_user_id="user_123", client_application_id="app_123", client_session_id="sess_123")
session = client.sessions.get("sid_123")
client.sessions.attach_client_user("sid_123", "user_123")
client.sessions.clear_client_user("sid_123")
client.sessions.attach_client_application("sid_123", "app_123")
client.sessions.clear_client_application("sid_123")
client.sessions.attach_client_session("sid_123", "sess_123")
client.sessions.clear_client_session("sid_123")
```

### Evaluate a session

Call `evaluate` from your server after your page or app sends you the Foil session ID. Foil waits up to `timeout_ms` milliseconds (default 5000, maximum 15000) for the result you ask for with `wait_for`: `"verdict"` (the default) waits for the decision, and `"fingerprint"` returns once the visitor fingerprint is known. You can save your own identifiers in the same call.

```python
evaluation = client.sessions.evaluate(
    "sid_123",
    wait_for="verdict",
    timeout_ms=5000,
    client_user_id="user_123",
)

if evaluation.status == "pending":
    evaluation = client.sessions.evaluate("sid_123")

if evaluation.decision is not None:
    print(evaluation.decision.automation.verdict, evaluation.decision.anomaly.level)
```

When `status == "pending"`, the wait ended before the result was ready and `decision` can be `None`. Call `evaluate` again to keep waiting. For this call the client raises the read timeout to `timeout_ms` plus 10 seconds when that is longer than your configured `timeout`, so the request outlasts the wait. The call is not retried automatically.

### Sealed token verification

```python
from foil_server import safe_verify_foil_token

result = safe_verify_foil_token(
    sealed_token,
    "sk_live_...",
)

if result.ok:
    decision = result.data.decision
    if decision.automation is not None:
        print(decision.automation.verdict, decision.automation.score)
    if decision.anomaly is not None:
        print(decision.anomaly.level, decision.anomaly.device.level, decision.anomaly.network.level)
else:
    print(result.error)
```

`decision.automation` says whether a person or automation drove the session: `verdict` is `"human"`, `"bot"` or `"inconclusive"`, and `score` runs from 0 to 100. `decision.anomaly` says how unusual the device and network look: `level` is `"clean"`, `"notice"`, `"elevated"` or `"high_risk"`, with a `score` and a `device` and `network` side. Both are also on session detail (`session.decision` and each entry in `session.previous_decisions`), on `latest_decision` in the session list, and on fingerprint activity. Each is `None` when Foil has no score for that decision. Only session detail's current `decision` and `evaluate` list the anomaly reasons on each side; elsewhere `reasons` is an empty list. The `verdict` argument of `sessions.list` filters on the automation verdict.

### Pagination

```python
for session in client.sessions.iter(search="signup"):
    automation = session.latest_decision.automation
    print(session.id, automation.verdict if automation is not None else None)
```

### Fingerprints

```python
page = client.fingerprints.list(sort="seen_count")
fingerprint = client.fingerprints.get("vid_123")
```

### Organizations

```python
organization = client.organizations.get("org_123")
updated = client.organizations.update("org_123", name="New Name")
```

### Organization API keys

```python
created = client.organizations.api_keys.create(
    "org_123",
    name="Production",
    type="secret",
    scopes=["sessions:list", "sessions:read"],
    allowed_ips=["203.0.113.0/24"],
    expires_at="2027-06-30T00:00:00Z",
)

# Remove the limits: the key works from any address and doesn't expire.
client.organizations.api_keys.update("org_123", created.id, allowed_ips=[])
client.organizations.api_keys.clear_expires_at("org_123", created.id)

client.organizations.api_keys.revoke("org_123", created.id)
```

### Webhooks

```python
endpoint = client.webhooks.create_endpoint(
    "org_123",
    name="Production alerts",
    url="https://example.com/foil/webhook",
    event_types=["session.result.persisted"],
)

events = client.webhooks.list_events(
    "org_123",
    endpoint_id=endpoint.id,
    type="session.result.persisted",
)

print(events.items[0].webhook_deliveries[0].status)
```

#### Verifying webhook deliveries

Every webhook delivery is signed with your endpoint's signing secret. Verify the `X-Foil-Timestamp` and `X-Foil-Signature` headers against the raw request body before trusting the payload:

```python
import os

from foil_server import parse_webhook_event, verify_and_parse_webhook_event, verify_webhook_signature

valid = verify_webhook_signature(
    secret=os.environ["FOIL_WEBHOOK_SECRET"],
    timestamp=request.headers["X-Foil-Timestamp"],
    raw_body=raw_body,
    signature=request.headers["X-Foil-Signature"],
)

# Verify and parse in one step. Raises ValueError if the signature is invalid or expired.
event = verify_and_parse_webhook_event(
    secret=os.environ["FOIL_WEBHOOK_SECRET"],
    timestamp=request.headers["X-Foil-Timestamp"],
    raw_body=raw_body,
    signature=request.headers["X-Foil-Signature"],
)

if event.type == "session.result.persisted":
    print(event.data)

# Parse a payload you have already verified.
parsed = parse_webhook_event(raw_body)
```

Signatures older than five minutes are rejected by default. Pass `max_age_seconds` to change the tolerance.

### Error handling

```python
from foil_server import FoilApiError

try:
    client.sessions.list(limit=999)
except FoilApiError as error:
    print(error.status, error.code, error.message)
    if error.status == 429 and error.retry_after is not None:
        print(f"Retry in {error.retry_after} seconds")
```

`error.retry_after` holds the `Retry-After` header in seconds, or `None` when the response has no such header or its value is not a whole number of seconds.

## Support

If you need help integrating Foil, start with [usefoil.com/docs](https://usefoil.com/docs).

### Feedback

Use a secret key with `feedback:write` to submit and retract feedback or `feedback:read` to list and retrieve it.

```python
item = {"target": {"session_id": session_id}, "label": {"name": "reviewed"}, "external_id": "review-42"}
feedback = client.feedback.create(item)
page = client.feedback.list(session_id=session_id)
client.feedback.retract(feedback.id)
```

Use `client.feedback.batches` to create, append to, list, get, or retract a batch. Each create or append accepts up to 10,000 items and 4 MiB. Supply an external ID per item when an append may be retried.
