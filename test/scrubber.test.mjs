import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

import {
  PiiScrubberError,
  createPiiScrubber,
} from "../dist/esm/index.js";

const require = createRequire(import.meta.url);

function mockFetch(responder) {
  const calls = [];
  const fetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input.url;
    calls.push({ url, init });
    const { status = 200, body } = await responder(url, init);
    return new Response(JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    });
  };
  return { fetch, calls };
}

function textResult(overrides = {}) {
  return {
    redacted_text: "[EMAIL_REDACTED]",
    findings_count: 1,
    entities_detected: [{ type: "email", count: 1 }],
    ...overrides,
  };
}

test("redactText sends query parameters and bearer auth", async () => {
  const { fetch, calls } = mockFetch(() => ({ body: textResult() }));
  const scrubber = createPiiScrubber({ apiKey: "test-key", fetch });

  const result = await scrubber.redactText("mail alice@example.com", {
    entities: ["email", "credit_card"],
    customPatterns: ["ACCT-\\d+"],
  });

  assert.equal(result.redacted_text, "[EMAIL_REDACTED]");
  assert.equal(calls.length, 1);

  const url = new URL(calls[0].url);
  assert.equal(url.origin, "https://zylalabs.com");
  assert.equal(url.pathname, "/api/16371/pii-and-secret-redaction-api/47257/redact-text");
  assert.equal(url.searchParams.get("text"), "mail alice@example.com");
  assert.equal(url.searchParams.get("mode"), "placeholder");
  assert.equal(url.searchParams.get("entities"), "email,credit_card");
  assert.equal(url.searchParams.get("custom_patterns"), JSON.stringify(["ACCT-\\d+"]));
  assert.equal(calls[0].init.method, "POST");
  assert.equal(calls[0].init.headers.authorization, "Bearer test-key");
  assert.equal(calls[0].init.headers.accept, "application/json");
});

test("redactJson serializes the payload and sensitive keys", async () => {
  const { fetch, calls } = mockFetch(() => ({
    body: {
      redacted_payload: { email: "[REDACTED]" },
      redacted_fields: ["$.email"],
      findings_count: 1,
    },
  }));
  const scrubber = createPiiScrubber({ apiKey: "k", fetch, mode: "mask" });

  const payload = { email: "alice@example.com" };
  const result = await scrubber.redactJson(payload, { sensitiveKeys: ["email"] });

  assert.deepEqual(result.redacted_payload, { email: "[REDACTED]" });
  const url = new URL(calls[0].url);
  assert.equal(url.pathname, "/api/16371/pii-and-secret-redaction-api/47258/redact-json");
  assert.equal(url.searchParams.get("payload"), JSON.stringify(payload));
  assert.equal(url.searchParams.get("sensitive_keys"), "email");
  assert.equal(url.searchParams.get("mode"), "mask");
});

test("scanSecrets sends content and entropy threshold", async () => {
  const { fetch, calls } = mockFetch(() => ({
    body: {
      safe: false,
      risk_level: "critical",
      findings_count: 1,
      matches: [{ type: "aws_access_key", line: 2, preview: "AK***LE" }],
    },
  }));
  const scrubber = createPiiScrubber({ apiKey: "k", fetch });

  const result = await scrubber.scanSecrets("line 1\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", {
    entropyThreshold: 4.5,
  });

  assert.equal(result.risk_level, "critical");
  assert.equal(result.matches[0].preview, "AK***LE");
  const url = new URL(calls[0].url);
  assert.equal(url.pathname, "/api/16371/pii-and-secret-redaction-api/47259/scan-secrets");
  assert.equal(url.searchParams.get("content"), "line 1\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE");
  assert.equal(url.searchParams.get("entropy_threshold"), "4.5");
});

test("unwraps responses that carry a data envelope", async () => {
  const { fetch } = mockFetch(() => ({ body: { data: textResult({ redacted_text: "clean" }) } }));
  const scrubber = createPiiScrubber({ apiKey: "k", fetch });
  const result = await scrubber.redactText("x");
  assert.equal(result.redacted_text, "clean");
});

test("failOpen defaults to true and returns the original text", async () => {
  const { fetch } = mockFetch(() => ({
    status: 429,
    body: { detail: "Rate limit exceeded" },
  }));
  const scrubber = createPiiScrubber({ apiKey: "k", fetch });

  const result = await scrubber.redactText("card 4111-1111-1111-1111");

  assert.equal(result.redacted_text, "card 4111-1111-1111-1111");
  assert.equal(result.degraded, true);
  assert.match(result.error, /HTTP 429/);
  assert.match(result.error, /Rate limit exceeded/);
});

test("failOpen false throws PiiScrubberError with the status", async () => {
  const { fetch } = mockFetch(() => ({ status: 503, body: { detail: "unavailable" } }));
  const scrubber = createPiiScrubber({ apiKey: "k", fetch, failOpen: false });

  await assert.rejects(
    () => scrubber.redactJson({ email: "alice@example.com" }),
    (error) => {
      assert.ok(error instanceof PiiScrubberError);
      assert.equal(error.status, 503);
      assert.match(error.message, /HTTP 503/);
      return true;
    },
  );
});

test("network errors are fail-open by default", async () => {
  const fetch = async () => {
    throw new Error("connection reset");
  };
  const scrubber = createPiiScrubber({ apiKey: "k", fetch });

  const result = await scrubber.scanSecrets("secret");

  assert.equal(result.degraded, true);
  assert.equal(result.safe, false);
  assert.equal(result.risk_level, "unknown");
  assert.match(result.error, /connection reset/);
});

test("middleware scrubs object bodies and attaches the result", async () => {
  const response = {
    redacted_payload: { email: "[EMAIL_REDACTED]" },
    redacted_fields: ["$.email"],
    findings_count: 1,
  };
  const { fetch } = mockFetch(() => ({ body: response }));
  const scrubber = createPiiScrubber({ apiKey: "k", fetch });

  const req = { body: { email: "alice@example.com" } };
  let nextCalls = 0;

  await scrubber.middleware()(req, {}, (error) => {
    nextCalls += 1;
    assert.equal(error, undefined);
  });

  assert.equal(nextCalls, 1);
  assert.deepEqual(req.body, response.redacted_payload);
  assert.deepEqual(req.piiRedaction, response);
});

test("middleware scrubs string bodies and skips non-JSON bodies", async () => {
  const { fetch, calls } = mockFetch(() => ({ body: textResult() }));
  const scrubber = createPiiScrubber({ apiKey: "k", fetch });

  const stringRequest = { body: "email alice@example.com" };
  await scrubber.middleware()(stringRequest, {}, () => {});
  assert.equal(stringRequest.body, "[EMAIL_REDACTED]");
  assert.equal(calls.length, 1);

  const bufferRequest = { body: Buffer.from("raw") };
  await scrubber.middleware()(bufferRequest, {}, () => {});
  assert.ok(Buffer.isBuffer(bufferRequest.body));
  assert.equal(calls.length, 1);
});

test("fastifyHook scrubs the request body", async () => {
  const response = {
    redacted_payload: { email: "[EMAIL_REDACTED]" },
    redacted_fields: ["$.email"],
    findings_count: 1,
  };
  const { fetch } = mockFetch(() => ({ body: response }));
  const scrubber = createPiiScrubber({ apiKey: "k", fetch });
  const request = { body: { email: "alice@example.com" } };

  await scrubber.fastifyHook()(request);

  assert.deepEqual(request.body, response.redacted_payload);
  assert.deepEqual(request.piiRedaction, response);
});

test("middleware forwards errors when failOpen is false", async () => {
  const { fetch } = mockFetch(() => ({ status: 500, body: { detail: "boom" } }));
  const scrubber = createPiiScrubber({ apiKey: "k", fetch, failOpen: false });

  const req = { body: { email: "alice@example.com" } };
  let forwarded;

  await scrubber.middleware()(req, {}, (error) => {
    forwarded = error;
  });

  assert.ok(forwarded instanceof PiiScrubberError);
  assert.deepEqual(req.body, { email: "alice@example.com" });
});

test("constructor validates apiKey and mode", () => {
  assert.throws(() => createPiiScrubber({ apiKey: "" }), TypeError);
  assert.throws(() => createPiiScrubber({ apiKey: "k", mode: "nope" }), TypeError);
});

test("custom baseUrl is normalized", async () => {
  const { fetch, calls } = mockFetch(() => ({ body: textResult() }));
  const scrubber = createPiiScrubber({ apiKey: "k", baseUrl: "https://example.test/", fetch });

  await scrubber.redactText("x");

  assert.ok(calls[0].url.startsWith("https://example.test/api/16371/"));
});

test("CommonJS require resolves the package export", () => {
  const cjs = require("express-pii-scrubber");
  assert.equal(typeof cjs.createPiiScrubber, "function");
  assert.equal(typeof cjs.PiiScrubberError, "function");

  const scrubber = cjs.createPiiScrubber({ apiKey: "k" });
  assert.equal(typeof scrubber.middleware, "function");
});
