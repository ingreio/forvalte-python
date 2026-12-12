# forvalte (Python)

Python SDK for the Forvalte billing API: a thin API client (sync and async), offline
license verification and webhook signature verification. The only runtime dependency is
`cryptography`; HTTP uses the standard library.

## Install from PyPI

```sh
pip install forvalte==1.1.0
```

## API client

The API key selects the app and environment, so customer routes take no app argument.
Use a server key (`fvt_sec_...`) on your backend, or a publishable key (`fvt_pub_...`)
together with the signed-in user's token.

```python
from forvalte import ForvalteClient, AsyncForvalteClient, ForvalteError

client = ForvalteClient("https://api.forvalte.com", "fvt_sec_test_...", timeout=30)
client.identify("customer-1", name="Ada Lovelace", email="ada@example.com")  # {"id": "customer-1"}
client.offerings()                                   # {"offerings": [...]}
client.get_entitlement("customer-1")                 # {"plan", "status", "capacity", ...}
client.create_checkout("customer-1", "pro_monthly", quantity=3, email="owner@example.com")
client.create_portal("customer-1")                   # {"provider": "stripe", "url": ...}
client.exchange_license("my-app", evidence)          # public route; no key is sent

app_client = AsyncForvalteClient(base_url, "fvt_pub_test_...", user_token=id_token)
await app_client.identify("customer-1", name="Ada Lovelace")
entitlement = await app_client.get_entitlement("customer-1")
```

`identify` calls `PUT /v1/customers/{customerId}` without an `Idempotency-Key`;
omitted fields (`None`) preserve stored values and empty strings (`""`) clear
them. Checkout and portal calls send a fresh `Idempotency-Key`. Failures raise `ForvalteError`
with `status`, `code`, `message`, `request_id`, `next_action` and `retryable`. A network
failure has status 0 and code `network_error`. A provider outage (503) is retryable and
never means the customer is inactive.

## Licenses

```python
from forvalte import verify_license, LicenseError

claims = verify_license(token, public_key, app="my-app")   # raises LicenseError(reason)
```

`public_key` is the raw 32-byte Ed25519 key in base64url, as served by
`GET /v1/apps/{app}/license-keys`. The check requires `alg` `EdDSA`, `typ`
`forvalte-license+jwt`, `iss` `forvalte`, a valid signature and an unexpired `exp`
(a one-time license has no `exp`). Pass `now=` to verify at a fixed time.

## Webhooks

```python
from forvalte import verify_webhook, WebhookError

verify_webhook(request.headers["Forvalte-Signature"], raw_body, secret)  # raises WebhookError
```

The header is `t=<unix>,v1=<hex HMAC-SHA256(secret, t + "." + body)>`; any one matching
`v1` passes, so secret rotation can send two. Timestamps more than `tolerance_seconds`
(default 300) from now are rejected. Verify the raw body before parsing it.

## Tests

```sh
PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v
```

The suite runs offline and checks `testdata/license-vectors.json`.
