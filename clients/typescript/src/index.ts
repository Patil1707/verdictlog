/**
 * Verdictlog TypeScript client (0.1).
 *
 * Mirrors the Python client enough to log events, list records, and fetch
 * reports from Node / edge runtimes. Cryptographic verification stays in the
 * Python CLI / standalone verify page for now.
 */

import { createHmac, createHash, hkdfSync, randomUUID } from "node:crypto";

export type Actor =
  | { type: "ai"; id: string; model: string; model_version: string; model_digest?: string; role?: string }
  | { type: "human"; id: string; role?: string }
  | { type: "system"; id: string; role?: string };

export type VerdictEvent = {
  type: string;
  subject: string;
  actor: Actor;
  outcome?: string;
  policy?: { id: string; version: string };
  confidence?: string;
  evidence?: Record<string, string>;
  duration_ms?: number;
  occurred_at?: string;
  reasons?: string[];
  attrs?: Record<string, string>;
  attestation?: Record<string, unknown>;
};

export class VerdictlogError extends Error {
  status: number;
  detail: unknown;
  constructor(status: number, detail: unknown) {
    super(`${status}: ${typeof detail === "string" ? detail : JSON.stringify(detail)}`);
    this.status = status;
    this.detail = detail;
  }
}

const PURPOSE_RE = /^[a-z0-9_.-]{1,40}$/;

/** HMAC-SHA256 fingerprints with optional HKDF purpose keys (matches Python Fingerprinter). */
export class Fingerprinter {
  private secret: Buffer;
  private keys = new Map<string, Buffer>();

  constructor(secret: string | Buffer) {
    const buf = typeof secret === "string" ? Buffer.from(secret, "utf8") : secret;
    if (buf.length < 32) throw new Error("use a secret of at least 32 bytes");
    this.secret = buf;
  }

  keyFor(purpose: string): Buffer {
    if (!PURPOSE_RE.test(purpose || "")) {
      throw new Error("purpose must be 1-40 chars of a-z 0-9 _ . -");
    }
    let key = this.keys.get(purpose);
    if (!key) {
      key = Buffer.from(
        hkdfSync(
          "sha256",
          this.secret,
          Buffer.alloc(0),
          Buffer.from(`verdictlog/fingerprint/v1/${purpose}`, "utf8"),
          32,
        ),
      );
      this.keys.set(purpose, key);
    }
    return key;
  }

  /** HMAC-SHA256 fingerprint. Objects and arrays are serialised exactly as the Python client does
   * (`json.dumps(value, sort_keys=True, separators=(",", ":"))`), so both give the same digest.
   * Use whole numbers only: Python and JavaScript print some fractions differently. */
  digest(value: string | Buffer | unknown, purpose?: string): string {
    let data: Buffer;
    if (Buffer.isBuffer(value)) data = value;
    else if (typeof value === "string") data = Buffer.from(value, "utf8");
    else data = Buffer.from(pythonJson(value), "utf8");
    const key = purpose ? this.keyFor(purpose) : this.secret;
    return createHmac("sha256", key).update(data).digest("hex");
  }
}

function byCodePoint(a: string, b: string): number {
  const x = Array.from(a), y = Array.from(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const d = x[i].codePointAt(0)! - y[i].codePointAt(0)!;
    if (d) return d;
  }
  return x.length - y.length;
}

/** Python's `json.dumps(v, sort_keys=True, separators=(",", ":"))`, including `ensure_ascii`. */
export function pythonJson(v: unknown): string {
  if (v === null || v === undefined) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Error("cannot fingerprint NaN or Infinity");
    return String(v);
  }
  if (typeof v === "string") {
    return JSON.stringify(v).replace(
      /[\u007f-\uffff]/g,
      (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
    );
  }
  if (Array.isArray(v)) return "[" + v.map(pythonJson).join(",") + "]";
  if (typeof v === "object") {
    const o = v as Record<string, unknown>;
    return (
      "{" +
      Object.keys(o)
        .sort(byCodePoint)
        .map((k) => pythonJson(k) + ":" + pythonJson(o[k]))
        .join(",") +
      "}"
    );
  }
  throw new Error(`cannot fingerprint a ${typeof v}`);
}

export type ClientOptions = {
  apiKey: string;
  baseUrl: string;
  timeoutMs?: number;
  retries?: number;
  fetch?: typeof fetch;
};

export class Verdictlog {
  readonly baseUrl: string;
  private apiKey: string;
  private timeoutMs: number;
  private retries: number;
  private fetchImpl: typeof fetch;

  constructor(opts: ClientOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/$/, "");
    this.apiKey = opts.apiKey;
    this.timeoutMs = opts.timeoutMs ?? 10_000;
    this.retries = opts.retries ?? 3;
    this.fetchImpl = opts.fetch ?? fetch;
  }

  private async request(method: string, path: string, body?: unknown, headers: Record<string, string> = {}) {
    let last: unknown;
    for (let attempt = 0; attempt <= this.retries; attempt++) {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
      try {
        const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
          method,
          headers: {
            Authorization: `Bearer ${this.apiKey}`,
            ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
            ...headers,
          },
          body: body !== undefined ? JSON.stringify(body) : undefined,
          signal: ctrl.signal,
        });
        clearTimeout(timer);
        if ((res.status < 500 && res.status !== 409 && res.status !== 429) || attempt === this.retries) {
          if (!res.ok) {
            let detail: unknown = await res.text();
            try {
              const j = JSON.parse(detail as string);
              detail = j.detail ?? j;
            } catch {
              /* keep text */
            }
            throw new VerdictlogError(res.status, detail);
          }
          if (res.status === 204) return null;
          return res.json();
        }
        last = new VerdictlogError(res.status, await res.text());
      } catch (e) {
        clearTimeout(timer);
        if (e instanceof VerdictlogError) throw e; // the server answered; retrying won't change it
        last = e;
        if (attempt === this.retries) throw e;
      }
      await new Promise((r) => setTimeout(r, Math.min(2 ** attempt * 250, 4000)));
    }
    throw last;
  }

  streams(): Promise<{ streams: Array<{ name: string; profile: string; size: number }> }> {
    return this.request("GET", "/v1/streams");
  }

  createStream(name: string, profile = "generic.v1") {
    return this.request("POST", "/v1/streams", { name, profile });
  }

  log(stream: string, event: VerdictEvent, idempotencyKey?: string) {
    return this.request("POST", `/v1/streams/${encodeURIComponent(stream)}/events`, event, {
      "Idempotency-Key": idempotencyKey || randomUUID().replace(/-/g, ""),
    });
  }

  async records(stream: string): Promise<unknown[]> {
    const out: unknown[] = [];
    let after = 0;
    for (;;) {
      const page = (await this.request(
        "GET",
        `/v1/streams/${encodeURIComponent(stream)}/records?after=${after}&limit=1000`,
      )) as { records: unknown[]; next_after: number | null };
      out.push(...page.records);
      if (!page.next_after) return out;
      after = page.next_after;
    }
  }

  checkpoint(stream: string) {
    return this.request("POST", `/v1/streams/${encodeURIComponent(stream)}/checkpoints`);
  }

  report(stream: string) {
    return this.request("GET", `/v1/streams/${encodeURIComponent(stream)}/report`);
  }

  publicKeys(): Promise<Record<string, string>> {
    return this.request("GET", "/v1/keys").then((doc: any) => {
      const out: Record<string, string> = {};
      for (const k of doc.keys || []) out[k.key_id] = k.public_key;
      return out;
    });
  }
}

/** SHA-256 hex of a string or buffer — useful for evidence fingerprints without HMAC. */
export function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}
