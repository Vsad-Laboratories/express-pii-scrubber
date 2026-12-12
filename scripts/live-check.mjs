import { createPiiScrubber } from "../dist/esm/index.js";

const apiKey = process.env.ZYLA_API_KEY;
if (!apiKey) {
  console.error("Set ZYLA_API_KEY to a Zyla marketplace key.");
  process.exit(1);
}

const scrubber = createPiiScrubber({ apiKey, failOpen: false });

const text = await scrubber.redactText(
  "user alice@example.com card 4111-1111-1111-1111 key sk-live-abcdefghijklmnopqrstuvwx",
);
console.log("redactText:", JSON.stringify(text));

if (
  text.redacted_text.includes("alice@example.com") ||
  text.redacted_text.includes("4111-1111-1111-1111") ||
  text.redacted_text.includes("sk-live-abcdefghijklmnopqrstuvwx")
) {
  throw new Error("live redactText left PII in the output");
}

const json = await scrubber.redactJson({
  user: { email: "bob@example.com" },
  payment: { card: "4111-1111-1111-1111" },
});
console.log("redactJson:", JSON.stringify(json));

if (json.findings_count < 1) {
  throw new Error("live redactJson found nothing");
}

const scan = await scrubber.scanSecrets("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE");
console.log("scanSecrets:", JSON.stringify(scan));

if (scan.safe !== false) {
  throw new Error("live scanSecrets missed a known AWS example key");
}

console.log("live check passed");
