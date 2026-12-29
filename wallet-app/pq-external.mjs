// Explicit, operator-configured external ML-DSA-44 command adapter.
// This is not a sandbox: a trusted command and local environment are required.
import { spawnSync } from "node:child_process";

const TIMEOUT_MS = 30_000;
const MAX_OUTPUT_BYTES = 16 * 1024;
const SIGNATURE_HEX_LENGTH = 2420 * 2;

// The external PQ signer does not need our classical seed/mnemonic,
// wallet decryption password, or node API credential. Preserve the
// operator's intentional PQ-provider settings and other environment.
const PRIVATE_WALLET_ENV = new Set([
  "NUSA_PRIVKEY", "NUSA_MNEMONIC", "NUSA_MNEMONIC_PASSPHRASE",
  "NUSA_WALLET_PASSWORD", "NUSA_KEYFILE", "RPC_API_KEY",
]);

export function invokeExternalMldsa44(command, message, timeoutMs = TIMEOUT_MS) {
  if (typeof command !== "string" || !command.trim() || !Buffer.isBuffer(message) ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > TIMEOUT_MS) {
    throw new Error("invalid external ML-DSA-44 signer configuration");
  }
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => !PRIVATE_WALLET_ENV.has(key.toUpperCase())),
  );
  let result;
  try {
    try {
      result = spawnSync(command, {
        shell: true,
        input: message.toString("hex") + "\n",
        env,
        timeout: timeoutMs,
        killSignal: "SIGKILL",
        maxBuffer: MAX_OUTPUT_BYTES,
      });
    } catch {
      throw new Error("PQ signer command failed");
    }
    // Output and error messages belong to an external program and may
    // contain sensitive data. Never repeat them to the terminal.
    if (result.error?.code === "ETIMEDOUT") throw new Error("PQ signer command timed out");
    if (result.error?.code === "ENOBUFS") throw new Error("PQ signer command exceeded output limit");
    if (result.error || result.status !== 0 || result.signal) throw new Error("PQ signer command failed");
    const sigHex = result.stdout.toString("utf8").trim().replace(/^0x/i, "");
    if (sigHex.length !== SIGNATURE_HEX_LENGTH || !/^[0-9a-fA-F]+$/.test(sigHex)) {
      throw new Error("PQ signer command must return exactly 2420 signature bytes as hex");
    }
    return Buffer.from(sigHex, "hex");
  } finally {
    result?.stdout?.fill(0);
    result?.stderr?.fill(0);
  }
}
