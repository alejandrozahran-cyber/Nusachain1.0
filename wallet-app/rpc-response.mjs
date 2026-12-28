// Shared streaming response boundary for Node fetch clients.
export async function boundedResponseText(resp, maxBytes) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) throw new TypeError("invalid RPC response size budget");
  const encoding = resp.headers.get("content-encoding");
  const declared = resp.headers.get("content-length");
  if ((encoding && encoding.toLowerCase() !== "identity") ||
      (declared !== null && (!/^\d{1,20}$/.test(declared) || BigInt(declared) > BigInt(maxBytes)))) {
    await resp.body?.cancel().catch(() => {});
    throw new Error("RPC response encoding or declared size unsupported");
  }
  if (!resp.body) throw new Error("RPC response has no body");
  const reader = resp.body.getReader();
  // A peer may split the body into tiny chunks. Grow one bounded
  // buffer geometrically instead of retaining an unbounded chunk list.
  let buffer = Buffer.allocUnsafe(Math.min(4096, maxBytes));
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!(value instanceof Uint8Array)) throw new Error("RPC response chunk is invalid");
      const end = total + value.byteLength;
      if (end > maxBytes) throw new Error("RPC response exceeded size budget");
      if (end > buffer.length) {
        const next = Buffer.allocUnsafe(Math.min(maxBytes, Math.max(end, buffer.length * 2)));
        next.set(buffer.subarray(0, total));
        buffer = next;
      }
      buffer.set(value, total);
      total = end;
    }
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(buffer.subarray(0, total));
  } catch (err) {
    await reader.cancel().catch(() => {});
    throw err;
  } finally {
    reader.releaseLock();
  }
}

export function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// Scan lexical string/number tokens before JSON.parse can discard repeated
// members or coerce overflowing numbers to Infinity. This is an iterative,
// bounded-depth preflight, not a replacement JSON parser.
export function parseUniqueRpcJson(text) {
  const scopes = [];
  const whitespace = c => c === 32 || c === 9 || c === 10 || c === 13;
  const digit = c => c >= 48 && c <= 57;
  const numberChar = c => digit(c) || c === 45 || c === 43 || c === 46 || c === 69 || c === 101;
  let i = 0;
  while (i < text.length) {
    const c = text.charCodeAt(i);
    if (c === 34) {
      const start = i++;
      let escaped = false, closed = false;
      while (i < text.length) {
        const ch = text.charCodeAt(i++);
        if (ch === 92) { escaped = true; i++; }
        else if (ch === 34) { closed = true; break; }
      }
      if (!closed) throw new Error("unterminated JSON string");
      let next = i;
      while (whitespace(text.charCodeAt(next))) next++;
      if (text.charCodeAt(next) === 58) {
        const key = escaped ? JSON.parse(text.slice(start, i)) : text.slice(start + 1, i - 1);
        const members = scopes.at(-1);
        if (!members || members.has(key)) throw new Error("duplicate JSON member");
        members.add(key);
      }
    } else if (c === 123 || c === 91) {
      if (scopes.length >= 128) throw new Error("JSON nesting limit");
      scopes.push(c === 123 ? new Set() : null);
      i++;
    } else if (c === 125 || c === 93) {
      if (!scopes.length) throw new Error("unbalanced JSON");
      scopes.pop();
      i++;
    } else if (c === 45 || digit(c)) {
      const start = i++;
      while (numberChar(text.charCodeAt(i))) i++;
      if (!Number.isFinite(Number(text.slice(start, i)))) throw new Error("nonfinite JSON number");
    } else {
      i++;
    }
  }
  // Native JSON.parse remains authoritative for all grammar checks.
  return JSON.parse(text);
}

export async function boundedResponseJson(resp, maxBytes) {
  const text = await boundedResponseText(resp, maxBytes);
  try { return parseUniqueRpcJson(text); }
  catch { throw new Error("RPC response is not valid JSON"); }
}

/** Node errors may include result:null; conflicting non-null results are refused. */
export function parseJsonRpcEnvelope(body, expectedId) {
  if (!isObject(body) || body.jsonrpc !== "2.0" || body.id !== expectedId) {
    throw new Error("invalid JSON-RPC response envelope");
  }
  if (body.error !== undefined && body.error !== null) {
    if (!isObject(body.error) || !Number.isSafeInteger(body.error.code) ||
        typeof body.error.message !== "string" || body.result != null) {
      throw new Error("invalid JSON-RPC error envelope");
    }
    return { error: body.error };
  }
  if (!Object.hasOwn(body, "result")) throw new Error("invalid JSON-RPC response envelope");
  return { result: body.result };
}
