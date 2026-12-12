/**
 * Zero-dependency client and Express/Fastify middleware for the Zyla API Hub
 * PII and Secret Redaction API, listing 16371.
 *
 * Marketplace transports parameters in the query string, so keep individual
 * payloads small; chunk large logs before scrubbing.
 */

export type RedactionMode = "placeholder" | "mask" | "hash";
export type RiskLevel = "none" | "low" | "high" | "critical" | "unknown";

export interface EntityCount {
  type: string;
  count: number;
}

export interface RedactTextResult {
  redacted_text: string;
  findings_count: number;
  entities_detected: EntityCount[];
  /** Present only when the API call failed and failOpen returned the input. */
  degraded?: boolean;
  error?: string;
}

export interface RedactJsonResult {
  redacted_payload: unknown;
  redacted_fields: string[];
  findings_count: number;
  degraded?: boolean;
  error?: string;
}

export interface SecretMatch {
  type: string;
  line: number;
  preview: string;
}

export interface ScanSecretsResult {
  safe: boolean;
  risk_level: RiskLevel;
  findings_count: number;
  matches: SecretMatch[];
  degraded?: boolean;
  error?: string;
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface PiiScrubberOptions {
  apiKey: string;
  mode?: RedactionMode;
  failOpen?: boolean;
  baseUrl?: string;
  timeoutMs?: number;
  fetch?: FetchLike;
}

export interface RedactTextOptions {
  mode?: RedactionMode;
  entities?: string[];
  customPatterns?: string[];
}

export interface RedactJsonOptions {
  mode?: RedactionMode;
  sensitiveKeys?: string[];
}

export interface ScanSecretsOptions {
  entropyThreshold?: number;
}

export interface ScrubberRequest {
  body?: unknown;
  piiRedaction?: unknown;
  [key: string]: unknown;
}

export type ScrubberNext = (error?: unknown) => void;
export type PiiMiddleware = (
  req: ScrubberRequest,
  res: unknown,
  next: ScrubberNext,
) => Promise<void>;

export class PiiScrubberError extends Error {
  readonly status?: number;

  constructor(message: string, status?: number) {
    super(message);
    this.name = "PiiScrubberError";
    this.status = status;
  }
}

const API_PATH = "/api/16371/pii-and-secret-redaction-api";
const ENDPOINTS = {
  text: { id: 47257, slug: "redact-text" },
  json: { id: 47258, slug: "redact-json" },
  secrets: { id: 47259, slug: "scan-secrets" },
} as const;
const MODES: readonly RedactionMode[] = ["placeholder", "mask", "hash"];
const USER_AGENT = "express-pii-scrubber/0.1.0";

function assertMode(value: string): RedactionMode {
  if (!MODES.includes(value as RedactionMode)) {
    throw new TypeError("mode must be one of: placeholder, mask, hash");
  }
  return value as RedactionMode;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function isJsonContainer(value: unknown): value is object {
  if (Array.isArray(value)) return true;
  if (value === null || typeof value !== "object") return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export class PiiScrubber {
  readonly mode: RedactionMode;
  readonly failOpen: boolean;

  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: FetchLike;

  constructor(options: PiiScrubberOptions) {
    if (typeof options?.apiKey !== "string" || options.apiKey.trim() === "") {
      throw new TypeError("createPiiScrubber requires a non-empty apiKey");
    }

    this.apiKey = options.apiKey;
    this.mode = assertMode(options.mode ?? "placeholder");
    this.failOpen = options.failOpen ?? true;
    this.baseUrl = (options.baseUrl ?? "https://zylalabs.com").replace(/\/+$/, "");
    this.timeoutMs = options.timeoutMs ?? 10_000;

    if (options.fetch) {
      this.fetchImpl = options.fetch;
    } else if (typeof globalThis.fetch === "function") {
      this.fetchImpl = (input, init) => globalThis.fetch(input, init);
    } else {
      throw new TypeError("This runtime has no fetch; pass options.fetch");
    }
  }

  /**
   * Redact emails, phones, Luhn-valid cards, SSNs, IBANs, IPs and credentials
   * in a string. On failure returns the original text with `degraded: true`
   * when `failOpen` is enabled; set `failOpen: false` to throw instead.
   */
  async redactText(text: string, options: RedactTextOptions = {}): Promise<RedactTextResult> {
    if (typeof text !== "string") throw new TypeError("text must be a string");

    const params = new URLSearchParams({
      text,
      mode: assertMode(options.mode ?? this.mode),
    });
    if (options.entities && options.entities.length > 0) {
      params.set("entities", options.entities.join(","));
    }
    if (options.customPatterns && options.customPatterns.length > 0) {
      params.set("custom_patterns", JSON.stringify(options.customPatterns));
    }

    try {
      return await this.request<RedactTextResult>(ENDPOINTS.text, params);
    } catch (error) {
      if (!this.failOpen) throw error;
      return {
        redacted_text: text,
        findings_count: 0,
        entities_detected: [],
        degraded: true,
        error: errorMessage(error),
      };
    }
  }

  /**
   * Recursively scrub a JSON value. Sensitive keys are replaced wholesale and
   * every string is scanned for PII and secrets.
   */
  async redactJson(payload: unknown, options: RedactJsonOptions = {}): Promise<RedactJsonResult> {
    if (payload === undefined) throw new TypeError("payload must be JSON-serializable");

    const params = new URLSearchParams({
      payload: JSON.stringify(payload),
      mode: assertMode(options.mode ?? this.mode),
    });
    if (options.sensitiveKeys && options.sensitiveKeys.length > 0) {
      params.set("sensitive_keys", options.sensitiveKeys.join(","));
    }

    try {
      return await this.request<RedactJsonResult>(ENDPOINTS.json, params);
    } catch (error) {
      if (!this.failOpen) throw error;
      return {
        redacted_payload: payload,
        redacted_fields: [],
        findings_count: 0,
        degraded: true,
        error: errorMessage(error),
      };
    }
  }

  /**
   * Detect leaked credentials without echoing them. The API returns masked
   * previews only, so raw secrets never enter your logs.
   */
  async scanSecrets(content: string, options: ScanSecretsOptions = {}): Promise<ScanSecretsResult> {
    if (typeof content !== "string") throw new TypeError("content must be a string");

    const params = new URLSearchParams({ content });
    if (options.entropyThreshold !== undefined) {
      params.set("entropy_threshold", String(options.entropyThreshold));
    }

    try {
      return await this.request<ScanSecretsResult>(ENDPOINTS.secrets, params);
    } catch (error) {
      if (!this.failOpen) throw error;
      return {
        safe: false,
        risk_level: "unknown",
        findings_count: 0,
        matches: [],
        degraded: true,
        error: errorMessage(error),
      };
    }
  }

  /**
   * Express/Fastify-compatible middleware. Run `express.json()` first, then
   * mount this; `req.body` is replaced in place and the full result is attached
   * as `req.piiRedaction`.
   */
  middleware(): PiiMiddleware {
    return async (req, _res, next) => {
      try {
        await this.apply(req);
        next();
      } catch (error) {
        next(error);
      }
    };
  }

  /**
   * Fastify async `preHandler` hook. Throws only when `failOpen` is false.
   */
  fastifyHook(): (request: ScrubberRequest) => Promise<void> {
    return async (request) => {
      await this.apply(request);
    };
  }

  private async apply(req: ScrubberRequest): Promise<void> {
    if (typeof req.body === "string") {
      const result = await this.redactText(req.body);
      req.body = result.redacted_text;
      req.piiRedaction = result;
    } else if (isJsonContainer(req.body)) {
      const result = await this.redactJson(req.body);
      req.body = result.redacted_payload;
      req.piiRedaction = result;
    }
  }

  private async request<T>(
    endpoint: { id: number; slug: string },
    params: URLSearchParams,
  ): Promise<T> {
    const url = `${this.baseUrl}${API_PATH}/${endpoint.id}/${endpoint.slug}?${params.toString()}`;

    let response: Response;
    try {
      response = await this.fetchImpl(url, {
        method: "POST",
        headers: {
          authorization: `Bearer ${this.apiKey}`,
          accept: "application/json",
          "user-agent": USER_AGENT,
        },
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (error) {
      throw new PiiScrubberError(`Network error calling Zyla API: ${errorMessage(error)}`);
    }

    if (!response.ok) {
      let detail = "";
      try {
        const body = (await response.json()) as Record<string, unknown>;
        const candidate = body.detail ?? body.message ?? body.title;
        if (typeof candidate === "string") detail = candidate;
      } catch {
        // Error body is not JSON; the status alone is still useful.
      }
      throw new PiiScrubberError(
        `Zyla API returned HTTP ${response.status}${detail ? `: ${detail}` : ""}`,
        response.status,
      );
    }

    const body = (await response.json()) as Record<string, unknown>;
    return (body.data !== undefined ? body.data : body) as T;
  }
}

export function createPiiScrubber(options: PiiScrubberOptions): PiiScrubber {
  return new PiiScrubber(options);
}

export default createPiiScrubber;
