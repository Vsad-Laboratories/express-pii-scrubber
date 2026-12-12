# express-pii-scrubber

> Deterministic, stateless API that scrubs emails, phones, Luhn-valid cards, SSNs, IBANs, IPs and leaked API keys from logs, prompts, webhooks and JSON before they reach Datadog, Sentry, CloudWatch or an LLM. Single-digit millisecond detection, zero data retention, RFC 7807 errors.

Zero-dependency Express and Fastify middleware plus a small client for the
[PII and Secret Redaction API](https://zylalabs.com) on Zyla API Hub. Node 18+,
TypeScript types included, no runtime packages.

- `redactText()` — scrub a log line, prompt, ticket or webhook string.
- `redactJson()` — recursively scrub nested objects and arrays.
- `scanSecrets()` — detect leaked credentials with masked previews only.
- `middleware()` / `fastifyHook()` — scrub `req.body` before your handler runs.
- `failOpen` (default `true`) — keep the host app up when the scrub API is rate
  limited or unreachable.

## Before → After

```json
{
  "user": { "email": "alice@example.com" },
  "payment": { "card": "4111-1111-1111-1111" },
  "log": "OPENAI_API_KEY=sk-live-abcdefghijklmnopqrstuvwx"
}
```

```json
{
  "redacted_payload": {
    "user": { "email": "[EMAIL_REDACTED]" },
    "payment": { "card": "[CREDIT_CARD_REDACTED]" },
    "log": "OPENAI_API_KEY=[OPENAI_KEY_REDACTED]"
  },
  "redacted_fields": ["$.user.email", "$.payment.card", "$.log"],
  "findings_count": 3
}
```

Cards must pass the Luhn checksum, SSNs and IBANs are structure-checked, and
secrets are matched by provider prefix or entropy. The API is stateless: payloads
are processed in memory and never stored.

## Quickstart

```sh
npm install github:Vsad-Laboratories/express-pii-scrubber
```

npm 11.6+ and npm 12 block git dependencies by default. If you see
`EALLOWGIT`, opt in for this install:

```sh
npm install --allow-git=all github:Vsad-Laboratories/express-pii-scrubber
```

Local clone alternative:

```sh
git clone https://github.com/Vsad-Laboratories/express-pii-scrubber.git
cd express-pii-scrubber
npm install
npm run build
```

```ts
import express from "express";
import { createPiiScrubber } from "express-pii-scrubber";

const app = express();
app.use(express.json());

const scrubber = createPiiScrubber({
  apiKey: process.env.ZYLA_API_KEY!,
  mode: "placeholder", // placeholder | mask | hash
  failOpen: true,
});

// Replaces req.body with the redacted payload and sets req.piiRedaction.
app.use(scrubber.middleware());

app.post("/tickets", (req, res) => {
  // req.body is already scrubbed, including nested arrays and objects.
  res.json({ ok: true, redacted_fields: req.piiRedaction?.redacted_fields });
});

app.listen(3000);
```

Fastify:

```ts
import Fastify from "fastify";

const app = Fastify();
app.addHook("preHandler", scrubber.fastifyHook());
```

Direct calls:

```ts
const text = await scrubber.redactText("card 4111-1111-1111-1111");
// text.redacted_text === "card [CREDIT_CARD_REDACTED]"

const json = await scrubber.redactJson({
  email: "alice@example.com",
  password: "hunter2",
});

const scan = await scrubber.scanSecrets("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE");
// scan.safe === false, scan.matches[0].preview === "AK***LE"
```

### Options

| Option | Default | Purpose |
|---|---|---|
| `apiKey` | required | Zyla API key sent as `Authorization: Bearer`. |
| `mode` | `"placeholder"` | `placeholder`, `mask`, or `hash` (SHA-256 prefix). |
| `failOpen` | `true` | Return the input with `degraded: true` instead of throwing. |
| `baseUrl` | `https://zylalabs.com` | Override only for testing or a proxy. |
| `timeoutMs` | `10000` | Abort the request after this many milliseconds. |
| `fetch` | global `fetch` | Inject a mock or custom transport. |

## Fail-open behavior

The default keeps production traffic flowing when the scrub API is down or rate
limited:

- `redactText` / `redactJson` return the original input with `degraded: true` and
  an `error` message.
- `scanSecrets` returns `safe: false`, `risk_level: "unknown"`, and `degraded: true`.
  It never reports unknown content as safe.
- The middleware passes the request through untouched.

This is an availability trade-off: during an outage, unscrubbed data can reach
your handler. Set `failOpen: false` on compliance-critical paths to throw
`PiiScrubberError` instead.

## Notes and limits

- Zyla forwards listing parameters in the query string, so marketplace payloads
  are bounded by the proxy URL length. Chunk large logs and request bodies, or
  scrub at the field level.
- `express.json()` (or Fastify's body parser) must run before the middleware.
  Non-JSON bodies such as buffers are left untouched.
- Detection is deterministic; `hash` mode is stable for the same input, so
  repeated log lines remain correlatable without exposing the value.
- Tests use Node's built-in runner and a mocked `fetch`; no network is touched:

```sh
npm test
```

## Get your free 7-day trial API key

Create a key and start scrubbing in minutes:

**→ [https://zylalabs.com](https://zylalabs.com)** — PII and Secret Redaction API,
listing `16371`. Free trial includes 50 calls.

## License

MIT © 2026 Vsad Labs
