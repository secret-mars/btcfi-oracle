/**
 * BTCFi Oracle — Cloudflare Worker
 *
 * Returns live yield/rate data from Stacks DeFi protocols.
 *
 * v1: Zest Protocol sBTC lending reserve state
 *
 * GET /       → full oracle response
 * GET /zest   → Zest sBTC reserve only
 * GET /health → uptime check
 */

interface Env {
  STACKS_API: string;
}

// --- Fetch timeout ---
// Abort outbound Stacks API requests after this many milliseconds.
const FETCH_TIMEOUT_MS = 8000;

// --- In-memory rate limiting ---
// Simple sliding-window counter per client IP.
// Limits: RATE_LIMIT_MAX requests per RATE_LIMIT_WINDOW_MS window.
// Note: in-memory state is per-isolate; across many CF edge nodes each
// isolate enforces limits independently, which is sufficient to blunt
// accidental or light abuse without requiring a KV store.
const RATE_LIMIT_MAX = 30;            // max requests per window
const RATE_LIMIT_WINDOW_MS = 60_000;  // 1-minute sliding window

interface RateEntry { count: number; windowStart: number; }
const rateLimitMap = new Map<string, RateEntry>();

function isRateLimited(ip: string): boolean {
  const now = Date.now();

  // Garbage-collect stale entries to prevent unbounded memory growth.
  // Any entry whose window has expired will be reset on next access anyway,
  // so it is safe to delete it now.
  for (const [key, val] of rateLimitMap) {
    if (now - val.windowStart >= RATE_LIMIT_WINDOW_MS) {
      rateLimitMap.delete(key);
    }
  }

  const entry = rateLimitMap.get(ip);
  if (!entry) {
    // New window
    rateLimitMap.set(ip, { count: 1, windowStart: now });
    return false;
  }
  entry.count++;
  if (entry.count > RATE_LIMIT_MAX) return true;
  return false;
}

const SENDER = "SP4DXVEC16FS6QR7RBKGWZYJKTXPC81W49W0ATJE";

// Serialized Clarity contract principal: SM3VDXK3WZZSA84XXFKAFAF15NNZX32CTSG82JFQ4.sbtc-token
// 06 = contract principal, 14 = SM Clarity version byte (20), then 20-byte hash + contract name
const ZEST_SBTC_ARG = "0x0614f6decc7cfff2a413bd7cd4f53c25ad7fd1899acc0a736274632d746f6b656e";

// --- Clarity hex parser ---

function hexToBytes(hex: string): Uint8Array {
  const h = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (h.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(h)) throw new Error("Invalid hex");
  const bytes = new Uint8Array(h.length / 2);
  for (let i = 0; i < h.length; i += 2) {
    bytes[i / 2] = parseInt(h.substring(i, i + 2), 16);
  }
  return bytes;
}

function bytesToHex(buf: Uint8Array): string {
  return Array.from(buf).map(b => b.toString(16).padStart(2, "0")).join("");
}

interface CVResult { value: any; length: number; }

function assertBounds(buf: Uint8Array, offset: number, need: number) {
  if (offset + need > buf.length) throw new Error("Buffer underflow");
}

function parseCV(buf: Uint8Array, offset: number): CVResult {
  assertBounds(buf, offset, 1);
  const tag = buf[offset];
  switch (tag) {
    case 0x00: return parseIntCV(buf, offset + 1, true);
    case 0x01: return parseIntCV(buf, offset + 1, false);
    case 0x03: return { value: true, length: 1 };
    case 0x04: return { value: false, length: 1 };
    case 0x05: return parsePrincipal(buf, offset);
    case 0x06: return parseContractPrincipal(buf, offset);
    case 0x07: { const r = parseCV(buf, offset + 1); return { value: r.value, length: 1 + r.length }; }
    case 0x08: { const r = parseCV(buf, offset + 1); return { value: { error: r.value }, length: 1 + r.length }; }
    case 0x09: return { value: null, length: 1 };
    case 0x0a: { const r = parseCV(buf, offset + 1); return { value: r.value, length: 1 + r.length }; }
    case 0x0c: return parseTuple(buf, offset);
    default: return { value: `unknown-0x${tag.toString(16)}`, length: 1 };
  }
}

function parseIntCV(buf: Uint8Array, offset: number, signed: boolean): CVResult {
  assertBounds(buf, offset, 16);
  let val = 0n;
  for (let i = 0; i < 16; i++) {
    val = (val << 8n) | BigInt(buf[offset + i]);
  }
  if (signed && val >= (1n << 127n)) val -= 1n << 128n;
  const num = (val > BigInt(Number.MAX_SAFE_INTEGER) || val < BigInt(Number.MIN_SAFE_INTEGER))
    ? val.toString() : Number(val);
  return { value: num, length: 17 };
}

function parsePrincipal(buf: Uint8Array, offset: number): CVResult {
  assertBounds(buf, offset, 22);
  const version = buf[offset + 1];
  const hash = bytesToHex(buf.slice(offset + 2, offset + 22));
  return { value: `principal:v${version}:${hash}`, length: 22 };
}

function parseContractPrincipal(buf: Uint8Array, offset: number): CVResult {
  assertBounds(buf, offset, 23);
  const version = buf[offset + 1];
  const hash = bytesToHex(buf.slice(offset + 2, offset + 22));
  const nameLen = buf[offset + 22];
  if (nameLen > 128) throw new Error("Contract name too long");
  assertBounds(buf, offset, 23 + nameLen);
  const name = new TextDecoder().decode(buf.slice(offset + 23, offset + 23 + nameLen));
  return { value: `principal:v${version}:${hash}.${name}`, length: 23 + nameLen };
}

function parseTuple(buf: Uint8Array, offset: number): CVResult {
  assertBounds(buf, offset, 5);
  const count = (buf[offset + 1] << 24) | (buf[offset + 2] << 16) | (buf[offset + 3] << 8) | buf[offset + 4];
  if (count > 1000) throw new Error("Tuple too large");
  let pos = offset + 5;
  const obj: Record<string, any> = {};
  for (let i = 0; i < count; i++) {
    assertBounds(buf, pos, 1);
    const keyLen = buf[pos]; pos++;
    assertBounds(buf, pos, keyLen);
    const key = new TextDecoder().decode(buf.slice(pos, pos + keyLen)); pos += keyLen;
    const cv = parseCV(buf, pos);
    obj[key] = cv.value;
    pos += cv.length;
  }
  return { value: obj, length: pos - offset };
}

function parseClarityHex(hex: string): any {
  return parseCV(hexToBytes(hex), 0).value;
}

// --- Contract read calls ---

async function callReadOnly(api: string, contractId: string, fn: string, args: string[]): Promise<any> {
  const [addr, name] = contractId.split(".");
  const url = `${api}/v2/contracts/call-read/${addr}/${name}/${fn}`;
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sender: SENDER, arguments: args }),
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`${fn}: ${res.status} ${await res.text()}`);
  const data = await res.json() as any;
  if (!data.okay) throw new Error(`${fn}: ${JSON.stringify(data)}`);
  return parseClarityHex(data.result);
}

async function getZestReserve(api: string) {
  const raw = await callReadOnly(api,
    "SP2VCQJGH7PHP2DJK7Z0V48AGBHQAW3R3ZW1QF4N.pool-borrow-v2-3",
    "get-reserve-state", [ZEST_SBTC_ARG]);
  return {
    protocol: "Zest Protocol",
    contract: "SP2VCQJGH7PHP2DJK7Z0V48AGBHQAW3R3ZW1QF4N.pool-borrow-v2-3",
    asset: "sBTC",
    current_liquidity_rate: raw["current-liquidity-rate"],
    current_variable_borrow_rate: raw["current-variable-borrow-rate"],
    total_borrows_variable: raw["total-borrows-variable"],
    total_borrows_stable: raw["total-borrows-stable"],
    supply_cap: raw["supply-cap"],
    borrow_cap: raw["borrow-cap"],
    is_active: raw["is-active"],
    is_frozen: raw["is-frozen"],
    borrowing_enabled: raw["borrowing-enabled"],
    decimals: raw["decimals"],
    last_updated_block: raw["last-updated-block"],
  };
}

// --- CORS + routing ---

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Cache-Control": "public, max-age=300",
};

function json(data: any, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status, headers: { "Content-Type": "application/json", ...CORS },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === "OPTIONS") return new Response(null, { headers: CORS });

    // Rate limiting — use CF-provided client IP header, fall back to a sentinel.
    const clientIp = request.headers.get("CF-Connecting-IP") ?? "unknown";
    if (isRateLimited(clientIp)) {
      return json(
        { error: "Too many requests. Limit: 30 per minute per IP." },
        429,
      );
    }

    const path = new URL(request.url).pathname;
    const api = env.STACKS_API;
    const ts = new Date().toISOString();

    try {
      if (path === "/health") return json({ status: "ok", timestamp: ts });

      if (path === "/zest") return json({ timestamp: ts, data: await getZestReserve(api) });

      if (path === "/" || path === "") {
        const zest = await getZestReserve(api);
        return json({ timestamp: ts, oracle: "oracle.drx4.xyz", version: 1, protocols: [zest] });
      }

      return json({ error: "Not found. Routes: /, /zest, /health" }, 404);
    } catch (err: any) {
      console.error("Oracle error:", err.message);
      return json({ error: "Failed to fetch oracle data", timestamp: ts }, 502);
    }
  },
};
