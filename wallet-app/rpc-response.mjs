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
    return new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(0, total));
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

export async function boundedResponseJson(resp, maxBytes) {
  const text = await boundedResponseText(resp, maxBytes);
  try { return JSON.parse(text); }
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
