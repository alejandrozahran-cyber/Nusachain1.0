"""ZaraX Layer-3 Python Client (Ed25519 + BLAKE3 + Signed HTTP RPC)."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import os
import re
import stat
import tempfile
import threading
import time
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple
import urllib.parse

from security import parse_allowed_recipients, sanitize_path_segment  # noqa: E402

try:
    import blake3  # type: ignore
except ImportError:  # pragma: no cover - minimal host fallback
    blake3 = None  # type: ignore

try:
    import httpx  # type: ignore
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore

try:
    from nacl.signing import SigningKey, VerifyKey  # type: ignore
except ImportError:  # pragma: no cover
    SigningKey = None  # type: ignore
    VerifyKey = None  # type: ignore

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # type: ignore
        Ed25519PrivateKey as _CryptoEd25519PrivateKey,
    )
    from cryptography.hazmat.primitives import serialization as _crypto_serialization  # type: ignore
except ImportError:  # pragma: no cover
    _CryptoEd25519PrivateKey = None  # type: ignore
    _crypto_serialization = None  # type: ignore


HRP = "nusa"
VERSION_ED25519 = 1
ADDR_LEN = 20
PUBKEY_LEN = 32
SIG_LEN = 64
NUSA_CHAIN_ID = 1_313_376_900
BASE_UNITS_PER_NUSA = 1_000_000_000_000
MAX_ROLLUP_RESPONSE_BYTES = 32 * 1024 * 1024
MAX_RPC_RESPONSE_BYTES = 32 * 1024 * 1024

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GEN = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]


_BLAKE3_IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
_BLAKE3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]


def _rotr32(v: int, n: int) -> int:
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF


def _blake3_g(s: List[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _blake3_compress(
    cv: List[int], block: bytes, block_len: int, counter: int, flags: int
) -> List[int]:
    m = [int.from_bytes(block[i * 4 : (i + 1) * 4], "little") for i in range(16)]
    s = list(cv) + list(_BLAKE3_IV[:4]) + [
        counter & 0xFFFFFFFF,
        (counter >> 32) & 0xFFFFFFFF,
        block_len,
        flags,
    ]
    for rnd in range(7):
        _blake3_g(s, 0, 4, 8, 12, m[0], m[1])
        _blake3_g(s, 1, 5, 9, 13, m[2], m[3])
        _blake3_g(s, 2, 6, 10, 14, m[4], m[5])
        _blake3_g(s, 3, 7, 11, 15, m[6], m[7])
        _blake3_g(s, 0, 5, 10, 15, m[8], m[9])
        _blake3_g(s, 1, 6, 11, 12, m[10], m[11])
        _blake3_g(s, 2, 7, 8, 13, m[12], m[13])
        _blake3_g(s, 3, 4, 9, 14, m[14], m[15])
        if rnd < 6:
            m = [m[p] for p in _BLAKE3_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def _blake3_digest(data: bytes) -> bytes:
    """Compute 32-byte BLAKE3 digest using C extension when installed or pure-Python fallback."""
    if blake3 is not None:
        return blake3.blake3(data).digest()
    chunks: List[List[int]] = []
    pos = 0
    chunk_idx = 0
    while True:
        chunk = data[pos : pos + 1024]
        cv = list(_BLAKE3_IV)
        if not chunk:
            out = _blake3_compress(cv, b"\x00" * 64, 0, chunk_idx, 1 | 2 | 8)
            return b"".join(x.to_bytes(4, "little") for x in out[:8])
        blocks = max(1, (len(chunk) + 63) // 64)
        for b_idx in range(blocks):
            blk = chunk[b_idx * 64 : (b_idx + 1) * 64]
            blk_len = len(blk)
            padded = blk + b"\x00" * (64 - blk_len)
            flags = (1 if b_idx == 0 else 0) | (2 if b_idx == blocks - 1 else 0)
            if len(data) <= 1024 and b_idx == blocks - 1:
                flags |= 8
            out = _blake3_compress(cv, padded, blk_len, chunk_idx, flags)
            cv = out[:8]
            if len(data) <= 1024 and b_idx == blocks - 1:
                return b"".join(x.to_bytes(4, "little") for x in cv)
        chunks.append(cv)
        pos += 1024
        chunk_idx += 1
        if pos >= len(data):
            break
    while len(chunks) > 1:
        next_level: List[List[int]] = []
        i = 0
        while i < len(chunks):
            if i + 1 < len(chunks):
                blk = b"".join(x.to_bytes(4, "little") for x in chunks[i] + chunks[i + 1])
                flags = 4 | (8 if len(chunks) == 2 else 0)
                out = _blake3_compress(_BLAKE3_IV, blk, 64, 0, flags)
                next_level.append(out[:8])
                if flags & 8:
                    return b"".join(x.to_bytes(4, "little") for x in out[:8])
                i += 2
            else:
                next_level.append(chunks[i])
                i += 1
        chunks = next_level
    return b"".join(x.to_bytes(4, "little") for x in chunks[0])


def _strict_rpc_json(raw: bytes | bytearray) -> Any:
    """Reject ambiguous/nonstandard JSON before interpreting RPC observations."""
    def unique(pairs):
        obj = {}
        for name, value in pairs:
            if name in obj:
                raise ValueError("duplicate member")
            obj[name] = value
        return obj

    def invalid_constant(_):
        raise ValueError("nonfinite number")

    def finite_float(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("nonfinite number")
        return number

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                          parse_constant=invalid_constant, parse_float=finite_float)
    except (ValueError, RecursionError):
        raise RuntimeError("RPC response is not valid JSON") from None


def _require_crypto() -> None:
    if SigningKey is None and _CryptoEd25519PrivateKey is None:
        raise RuntimeError(
            "PyNaCl (or cryptography) is required; install l3-ai/requirements.txt"
        )


def _require_http() -> None:
    if httpx is None:
        raise RuntimeError("httpx is required; install l3-ai/requirements.txt")


def _bech32_polymod(values: List[int]) -> int:
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            chk ^= _BECH32_GEN[i] if ((top >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> List[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_verify_checksum(hrp: str, data: List[int]) -> bool:
    return _bech32_polymod(_bech32_hrp_expand(hrp) + data) == 1


def _bech32_create_checksum(hrp: str, data: List[int]) -> List[int]:
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _convertbits(
    data: List[int] | bytes, frombits: int, tobits: int, pad: bool = True
) -> Optional[List[int]]:
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def bech32_encode(hrp: str, data: bytes) -> str:
    """Encode raw bytes into BIP-173 Bech32 (matching Rust `Variant::Bech32`)."""
    five_bit = _convertbits(data, 8, 5, pad=True)
    if five_bit is None:
        raise ValueError("Failed to convert address bytes to 5-bit groups")
    combined = five_bit + _bech32_create_checksum(hrp, five_bit)
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in combined)


def bech32_decode(addr: str) -> Tuple[str, bytes]:
    """Decode and validate a `nusa1...` Bech32 address into `(hrp, 20-byte payload)`."""
    if not addr or any(ord(x) < 33 or ord(x) > 126 for x in addr):
        raise ValueError("Invalid bech32 characters")
    if addr.lower() != addr and addr.upper() != addr:
        raise ValueError("Mixed case bech32 address is invalid")
    lower = addr.lower()
    pos = lower.rfind("1")
    if pos < 1 or pos + 7 > len(lower):
        raise ValueError("Invalid bech32 separator position")
    hrp = lower[:pos]
    data_part = lower[pos + 1 :]
    if not all(ch in _BECH32_CHARSET for ch in data_part):
        raise ValueError("Invalid bech32 data characters")
    data = [_BECH32_CHARSET.find(ch) for ch in data_part]
    if not _bech32_verify_checksum(hrp, data):
        raise ValueError("Invalid bech32 checksum")
    decoded = _convertbits(data[:-6], 5, 8, pad=False)
    if decoded is None:
        raise ValueError("Invalid bech32 padding")
    payload = bytes(decoded)
    if hrp != HRP:
        raise ValueError(f"Invalid address prefix: expected {HRP}, got {hrp}")
    if len(payload) != ADDR_LEN:
        raise ValueError(f"Invalid address length: expected {ADDR_LEN}, got {len(payload)}")
    return hrp, payload


def parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    # An unknown DRY_RUN value previously meant False, accidentally
    # selecting live mode. Never echo arbitrary environment contents.
    raise ValueError(f"{name} must be an explicit boolean")


def address_from_pubkey(pubkey_bytes: bytes) -> str:
    """Derive `nusa1...` Bech32 address as `blake3(pubkey)[0..20]`."""
    if len(pubkey_bytes) != PUBKEY_LEN:
        raise ValueError(f"Expected {PUBKEY_LEN}-byte Ed25519 pubkey")
    digest = _blake3_digest(pubkey_bytes)
    return bech32_encode(HRP, digest[:ADDR_LEN])


def encode_unsigned_tx(
    version: int,
    chain_id: int,
    sequence: int,
    fee: int,
    amount: int,
    to_addr: str,
    pubkey_bytes: bytes,
    memo: bytes = b"",
) -> bytes:
    """Encode an unsigned NusaTxV1 payload matching `src/core/nusa_tx.rs`."""
    if len(pubkey_bytes) != PUBKEY_LEN:
        raise ValueError(f"Pubkey must be {PUBKEY_LEN} bytes")
    _, to_bytes = bech32_decode(to_addr)
    clipped_memo = memo[:0xFFFF]
    return b"".join(
        [
            int(version).to_bytes(1, "big"),
            int(chain_id).to_bytes(4, "big"),
            int(sequence).to_bytes(8, "big"),
            int(fee).to_bytes(16, "big"),
            int(amount).to_bytes(16, "big"),
            to_bytes,
            pubkey_bytes,
            len(clipped_memo).to_bytes(2, "big"),
            clipped_memo,
        ]
    )


def hash_unsigned_tx(unsigned: bytes) -> bytes:
    """Compute the 32-byte BLAKE3 digest signed for `NusaTxV1`."""
    return _blake3_digest(unsigned)


def canonical_request_payload(
    method: str,
    path: str,
    body_bytes: bytes,
    nonce: int,
    timestamp: int,
    chain_id: int = NUSA_CHAIN_ID,
) -> bytes:
    """Build exact canonical v2 HTTP auth payload bound to `chain_id` (matching `src/core/auth.rs`)."""
    body_hash = hashlib.sha256(body_bytes).hexdigest()
    normalized_path = path if path.startswith("/") else f"/{path}"
    return (
        f"nusa-signed-request:v2\n"
        f"{int(chain_id)}\n"
        f"{method.upper()}\n"
        f"{normalized_path}\n"
        f"{body_hash}\n"
        f"{nonce}\n"
        f"{timestamp}"
    ).encode("utf-8")


def _update_len_prefixed(hasher_chunks: List[bytes], data: bytes) -> None:
    hasher_chunks.append(len(data).to_bytes(8, "big"))
    hasher_chunks.append(data)


def compute_l2_state_root(
    prev_state_root: str,
    balances: Dict[str, int],
    storage: Dict[str, str],
    tx_outputs: List[Tuple[str, str]],
) -> str:
    """Compute deterministic BLAKE3 L2 state root matching `l2-vm/src/lib.rs`."""
    parts: List[bytes] = [b"nusa-l2-state-root:v1"]
    _update_len_prefixed(parts, prev_state_root.encode("utf-8"))

    sorted_balances = sorted(
        ((addr, int(amt)) for addr, amt in balances.items() if int(amt) > 0),
        key=lambda item: item[0],
    )
    parts.append(len(sorted_balances).to_bytes(8, "big"))
    for addr, amt in sorted_balances:
        _update_len_prefixed(parts, addr.encode("utf-8"))
        parts.append(int(amt).to_bytes(16, "big"))

    sorted_storage = sorted(storage.items(), key=lambda item: item[0])
    parts.append(len(sorted_storage).to_bytes(8, "big"))
    for key, val in sorted_storage:
        _update_len_prefixed(parts, key.encode("utf-8"))
        _update_len_prefixed(parts, str(val).encode("utf-8"))

    parts.append(len(tx_outputs).to_bytes(8, "big"))
    for tx_hash, output in tx_outputs:
        _update_len_prefixed(parts, tx_hash.encode("utf-8"))
        _update_len_prefixed(parts, output.encode("utf-8"))

    return _blake3_digest(b"".join(parts)).hex()


@dataclass
class SignedNativeTx:
    tx_hash: str
    raw_signed: bytes
    raw_hex: str
    from_addr: str
    to_addr: str
    amount: int
    fee: int
    sequence: int
    chain_id: int


def _require_classical_configuration() -> None:
    """The current L3 signer is Ed25519-only; never silently downgrade.

    Deliberately refuse any hybrid key configuration, including malformed
    or incomplete fields, rather than loading the separate classical
    address or generating an ephemeral identity. This is a local preflight,
    not discovery of the remote node's actual policy.
    """
    require_pq = os.environ.get("NUSA_REQUIRE_PQ", "false").strip().lower()
    scheme = os.environ.get("NUSA_SIG_ALG", "ed25519").strip().lower()
    hybrid_fields = (
        "NUSA_PQ_PRIVKEY", "NUSA_PQ_PUBKEY", "NUSA_PQ_SCHEME",
        "NUSA_PQ_SIGN_CMD", "NUSA_HYBRID_ADDRESS", "NUSA_HYBRID_BACKUP",
    )
    if (require_pq != "false" or scheme != "ed25519"
            or any(field in os.environ for field in hybrid_fields)):
        raise RuntimeError(
            "L3 supports Ed25519 only; PQ/hybrid configuration requires "
            "a reviewed compatible signer. Refusing to start or downgrade."
        )


_MAX_NONCE = (1 << 64) - 1


def _open_private_parent(path: str) -> Tuple[int, str]:
    """Open the operator-provisioned service-owned directory, not a link."""
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise RuntimeError("live signer requires private no-follow file support")
    parent, name = os.path.split(os.path.abspath(path))
    if not name:
        raise RuntimeError("live signer requires a private file path")
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        meta = os.fstat(fd)
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid()
                or meta.st_mode & 0o077):
            raise RuntimeError("live signer directory must be privately owned")
        return fd, name
    except BaseException:
        os.close(fd)
        raise


def _read_private_file(parent_fd: int, name: str, limit: int,
                       missing_ok: bool = False) -> Optional[bytes]:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=parent_fd)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                or meta.st_mode & 0o077 or meta.st_nlink != 1
                or meta.st_size > limit):
            raise RuntimeError("live signer file must be bounded, regular and privately owned")
        raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise RuntimeError("live signer file exceeds size limit")
        return raw


def _read_private_seed(parent_fd: int, name: str) -> bytes:
    """Read only an explicitly selected stable local plaintext signer key.

    This does not change reading or writing nonce files, nor any signing
    or journal policy. The operator must still control the parent directory
    and its ancestors; metadata checks are not protection from a hostile owner.
    """
    limit = 512

    def valid(meta):
        return (stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
                and not meta.st_mode & 0o077 and meta.st_nlink == 1
                and 0 < meta.st_size <= limit)

    def identity(meta):
        return (meta.st_dev, meta.st_ino, meta.st_mode, meta.st_uid, meta.st_gid,
                meta.st_nlink, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)

    before = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if not valid(before):
        raise RuntimeError("invalid private key file")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                 dir_fd=parent_fd)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not valid(info) or identity(info) != identity(before):
            raise RuntimeError("private key file changed before read")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if (len(raw) != info.st_size or len(raw) > limit
                or not valid(after) or identity(after) != identity(info)):
            raise RuntimeError("private key file changed during read")
        return raw


def _read_live_nonce(parent_fd: int, name: str) -> Optional[int]:
    raw = _read_private_file(parent_fd, name, 21, missing_ok=True)
    if raw is None:
        return None
    if re.fullmatch(rb"(?:0|[1-9][0-9]{0,19})\n?", raw) is None:
        raise RuntimeError("invalid live nonce file; preserve it for operator recovery")
    value = int(raw)
    if value > _MAX_NONCE:
        raise RuntimeError("live nonce exceeds u64")
    return value


class NusaKeypair:
    """Ed25519 keypair + BLAKE3 Bech32 address derivation for ZaraX."""

    def __init__(self, signing_key: Any, raw_seed: Optional[bytes] = None):
        _require_crypto()
        self._signing_key = signing_key
        if SigningKey is not None and isinstance(signing_key, SigningKey):
            self._raw_seed = bytes(signing_key)
            self._pubkey_bytes = bytes(signing_key.verify_key)
        else:
            if raw_seed is None:
                raw_seed = signing_key.private_bytes(
                    encoding=_crypto_serialization.Encoding.Raw,
                    format=_crypto_serialization.PrivateFormat.Raw,
                    encryption_algorithm=_crypto_serialization.NoEncryption(),
                )
            self._raw_seed = raw_seed
            self._pubkey_bytes = signing_key.public_key().public_bytes(
                encoding=_crypto_serialization.Encoding.Raw,
                format=_crypto_serialization.PublicFormat.Raw,
            )
        self._address = address_from_pubkey(self._pubkey_bytes)

    @classmethod
    def generate(cls) -> "NusaKeypair":
        _require_crypto()
        if SigningKey is not None:
            return cls(SigningKey.generate())
        seed = os.urandom(32)
        return cls(_CryptoEd25519PrivateKey.from_private_bytes(seed), raw_seed=seed)

    @classmethod
    def from_hex(cls, key_hex: str) -> "NusaKeypair":
        _require_crypto()
        cleaned = key_hex.strip()
        if cleaned.lower().startswith("0x"):
            cleaned = cleaned[2:]
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError:
            raise ValueError("invalid Ed25519 private key hex") from None
        if len(raw) not in (32, 64):
            raise ValueError("Ed25519 private seed must be 32 bytes (or 64-byte keypair)")
        seed = raw[:32]
        if SigningKey is not None:
            pair = cls(SigningKey(seed))
        else:
            pair = cls(_CryptoEd25519PrivateKey.from_private_bytes(seed), raw_seed=seed)
        if len(raw) == 64 and not hmac.compare_digest(raw[32:], pair.pubkey_bytes):
            raise ValueError("Ed25519 keypair public suffix does not match private seed")
        return pair

    @classmethod
    def from_env_or_ephemeral(
        cls,
        env_var: str = "NUSA_PRIVATE_KEY",
        key_file_env: str = "NUSA_KEY_FILE",
        allow_ephemeral: bool = True,
    ) -> "NusaKeypair":
        _require_classical_configuration()
        for candidate in (env_var, "NUSA_AI_PRIVATE_KEY", "NUSA_PRIVATE_KEY"):
            raw_env = os.getenv(candidate, "").strip()
            if raw_env:
                return cls.from_hex(raw_env)

        key_file = os.getenv(key_file_env, "").strip()
        if key_file:
            # An explicitly selected plaintext key is private even in dry
            # run. Never read an unbounded stream or silently switch identity
            # when the requested file is missing, empty, or invalid.
            try:
                parent_fd, name = _open_private_parent(key_file)
                try:
                    raw = _read_private_seed(parent_fd, name)
                    return cls.from_hex(raw.decode("ascii"))
                finally:
                    os.close(parent_fd)
            except (OSError, UnicodeError, ValueError, RuntimeError):
                mode = "dry-run" if allow_ephemeral else "live"
                raise RuntimeError(f"invalid {mode} private key file; refusing to start") from None

        if not allow_ephemeral:
            raise RuntimeError(
                "Refusing to start in live mode (DRY_RUN=false) without an explicit private key"
            )
        return cls.generate()

    @property
    def pubkey_bytes(self) -> bytes:
        return self._pubkey_bytes

    @property
    def pubkey_hex(self) -> str:
        return "0x" + self._pubkey_bytes.hex()

    @property
    def seed_hex(self) -> str:
        return "0x" + self._raw_seed.hex()

    @property
    def address(self) -> str:
        return self._address

    def sign_bytes(self, payload: bytes) -> bytes:
        if SigningKey is not None and isinstance(self._signing_key, SigningKey):
            signed = self._signing_key.sign(payload)
            return bytes(signed.signature)
        return bytes(self._signing_key.sign(payload))

    def sign_native_tx(
        self,
        to_addr: str,
        amount: int,
        fee: int,
        sequence: int,
        memo: bytes = b"",
        chain_id: int = NUSA_CHAIN_ID,
    ) -> SignedNativeTx:
        unsigned = encode_unsigned_tx(
            version=VERSION_ED25519,
            chain_id=chain_id,
            sequence=sequence,
            fee=fee,
            amount=amount,
            to_addr=to_addr,
            pubkey_bytes=self._pubkey_bytes,
            memo=memo,
        )
        raw_hash = hash_unsigned_tx(unsigned)
        signature = self.sign_bytes(raw_hash)
        raw_signed = unsigned + signature
        return SignedNativeTx(
            tx_hash="0x" + raw_hash.hex(),
            raw_signed=raw_signed,
            raw_hex="0x" + raw_signed.hex(),
            from_addr=self._address,
            to_addr=to_addr,
            amount=amount,
            fee=fee,
            sequence=sequence,
            chain_id=chain_id,
        )

    def sign_http_headers(
        self,
        method: str,
        path: str,
        body_bytes: bytes,
        nonce: int,
        timestamp: Optional[int] = None,
        api_key: Optional[str] = None,
        chain_id: int = NUSA_CHAIN_ID,
    ) -> Dict[str, str]:
        ts = int(time.time()) if timestamp is None else int(timestamp)
        payload = canonical_request_payload(
            method, path, body_bytes, nonce, ts, chain_id=chain_id
        )
        signature = self.sign_bytes(payload)
        headers = {
            "x-nusa-signer": self._address,
            "x-nusa-pubkey": self.pubkey_hex,
            "x-nusa-nonce": str(nonce),
            "x-nusa-timestamp": str(ts),
            "x-nusa-chain-id": str(int(chain_id)),
            "x-nusa-signature": "0x" + signature.hex(),
        }
        if api_key:
            headers["x-api-key"] = api_key
        return headers


class NusaClient:
    """HTTP + JSON-RPC client for ZRAX Layer-1 Node & Layer-2 Rollups."""

    def __init__(
        self,
        rpc_url: Optional[str] = None,
        api_key: Optional[str] = None,
        chain_id: Optional[int] = None,
        keypair: Optional[NusaKeypair] = None,
        dry_run: Optional[bool] = None,
        timeout: float = 10.0,
        nonce_file: Optional[str] = None,
        allowed_recipients: Optional[FrozenSet[str]] = None,
    ):
        _require_classical_configuration()
        self.rpc_url = (
            rpc_url or os.getenv("NUSA_L1_RPC") or "http://127.0.0.1:8545"
        ).rstrip("/")
        self.api_key = (
            api_key if api_key is not None else os.getenv("RPC_API_KEY", "").strip()
        )
        raw_chain_id = os.getenv("NUSA_CHAIN_ID") or os.getenv("CHAIN_ID") or str(NUSA_CHAIN_ID)
        self.chain_id = int(chain_id if chain_id is not None else raw_chain_id)
        self.dry_run = (
            dry_run if dry_run is not None else parse_bool_env("DRY_RUN", True)
        )
        self.keypair = keypair or NusaKeypair.from_env_or_ephemeral(
            allow_ephemeral=self.dry_run
        )
        self.timeout = timeout
        self.allowed_recipients: FrozenSet[str] = (
            frozenset(allowed_recipients)
            if allowed_recipients is not None
            else parse_allowed_recipients()
        )
        self.nonce_file = (
            nonce_file
            if nonce_file is not None
            else os.getenv("NUSA_NONCE_FILE", "").strip() or None
        )
        self._nonce_lock = threading.Lock()
        initial_nonce = int(time.time() * 1000)
        self._live_persisted_nonce: Optional[int] = None
        self._nonce_persistence_failed = False
        if self.nonce_file and not self.dry_run:
            # Resolve relative path once; never create an operator directory.
            self.nonce_file = os.path.abspath(self.nonce_file)
            try:
                parent_fd, name = _open_private_parent(self.nonce_file)
                try:
                    self._live_persisted_nonce = _read_live_nonce(parent_fd, name)
                finally:
                    os.close(parent_fd)
            except (OSError, ValueError, RuntimeError):
                raise RuntimeError("invalid live nonce storage; refusing to start") from None
            if self._live_persisted_nonce is not None:
                initial_nonce = max(initial_nonce, self._live_persisted_nonce)
        elif self.nonce_file and os.path.exists(self.nonce_file):
            try:
                with open(self.nonce_file, "r", encoding="utf-8") as fh:
                    persisted = int((fh.read() or "0").strip())
                if persisted > initial_nonce:
                    initial_nonce = persisted
            except (OSError, ValueError):
                pass
        self._nonce_counter = initial_nonce

    def _persist_nonce_atomic(self, nonce: int) -> None:
        if not self.nonce_file:
            return
        if not self.dry_run:
            self._persist_live_nonce(nonce)
            return
        parent = os.path.dirname(os.path.abspath(self.nonce_file))
        os.makedirs(parent, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".nusa_nonce_", dir=parent)
        try:
            os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(f"{nonce}\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self.nonce_file)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def _persist_live_nonce(self, nonce: int) -> None:
        if self.nonce_file is None:
            raise RuntimeError("missing live nonce path")
        temp_name = ".nusa_nonce_" + os.urandom(16).hex()
        parent_fd, name = _open_private_parent(self.nonce_file)
        created = False
        try:
            # One signer per private path. Detect unexpected changes after
            # startup; never overwrite invalid or externally modified data.
            if _read_live_nonce(parent_fd, name) != self._live_persisted_nonce:
                raise RuntimeError("live nonce changed since last verified write")
            fd = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=parent_fd)
            created = True
            with os.fdopen(fd, "wb") as stream:
                stream.write(f"{nonce}\n".encode("ascii"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            created = False
            os.fsync(parent_fd)
            self._live_persisted_nonce = nonce
        finally:
            try:
                if created:
                    os.unlink(temp_name, dir_fd=parent_fd)
            finally:
                os.close(parent_fd)

    def next_nonce(self) -> int:
        with self._nonce_lock:
            if not self.dry_run and (self._nonce_persistence_failed
                                     or self._nonce_counter >= _MAX_NONCE):
                raise RuntimeError("live nonce unavailable; operator recovery required")
            self._nonce_counter += 1
            try:
                self._persist_nonce_atomic(self._nonce_counter)
            except Exception:
                if not self.dry_run:
                    self._nonce_persistence_failed = True
                    raise RuntimeError("live nonce persistence failed; refusing further signing") from None
                raise
            return self._nonce_counter

    def validate_recipient(self, to_addr: str, dry_run: bool = True) -> None:
        """Enforce operator allowlist (`ALLOWED_RECIPIENTS`) on outgoing transfers."""
        bech32_decode(to_addr)
        if self.allowed_recipients:
            if to_addr not in self.allowed_recipients:
                raise PermissionError(
                    f"recipient {to_addr} is not in ALLOWED_RECIPIENTS"
                )
        elif not dry_run:
            raise PermissionError(
                "ALLOWED_RECIPIENTS must be configured when DRY_RUN=false"
            )

    def _base_headers(self) -> Dict[str, str]:
        headers = {"content-type": "application/json"}
        if self.api_key:
            headers["x-api-key"] = self.api_key
        return headers

    @contextmanager
    def _rpc_stream(self, client, method: str, url: str, **kwargs: Any):
        """Keep HTTP status/type, never include configured URLs or redirect details.

        The original outbound request is unchanged. The status error carries a
        deliberately synthetic request/response (status only, no headers/body);
        callers must not log raw client configuration or third-party debug logs.
        """
        try:
            with client.stream(method, url, **kwargs) as resp:
                if not 200 <= resp.status_code < 300:
                    request = httpx.Request(method, "http://rpc.invalid/")
                    response = httpx.Response(resp.status_code, request=request)
                    raise httpx.HTTPStatusError(f"RPC HTTP {resp.status_code}",
                                                request=request, response=response)
                yield resp
        except httpx.TimeoutException:
            raise RuntimeError("RPC transport timed out") from None
        except httpx.RequestError:
            raise RuntimeError("RPC transport failed") from None
        except httpx.InvalidURL:
            raise RuntimeError("RPC URL invalid") from None

    def _bounded_json(self, client, method: str, url: str, *,
                      headers: Dict[str, str], max_bytes: int, **kwargs: Any) -> Any:
        """Read only plain JSON within a finite body budget; never follow redirects."""
        if type(max_bytes) is not int or not 0 < max_bytes <= MAX_RPC_RESPONSE_BYTES:
            raise ValueError("invalid RPC response size budget")
        deadline = time.monotonic() + self.timeout
        headers = {**headers, "accept-encoding": "identity"}
        buffer = bytearray()
        with self._rpc_stream(client, method, url, headers=headers, **kwargs) as resp:
            if resp.headers.get("content-encoding", "identity").lower() != "identity":
                raise RuntimeError("RPC response encoding unsupported")
            declared = resp.headers.get("content-length")
            if declared is not None:
                if not declared.isascii() or not declared.isdecimal() or len(declared) > 20:
                    raise RuntimeError("RPC response invalid content length")
                if int(declared) > max_bytes:
                    raise RuntimeError("RPC response exceeded size budget")
            for chunk in resp.iter_bytes(chunk_size=64 * 1024):
                if time.monotonic() >= deadline:
                    raise RuntimeError("RPC response exceeded time budget")
                if len(buffer) + len(chunk) > max_bytes:
                    raise RuntimeError("RPC response exceeded size budget")
                buffer.extend(chunk)
            if time.monotonic() >= deadline:
                raise RuntimeError("RPC response exceeded time budget")
        return _strict_rpc_json(buffer)

    # RPC credentials are scoped to the operator-configured origin. Never
    # inherit HTTP(S)/ALL_PROXY or environment TLS trust overrides; keep
    # ordinary certificate verification enabled and redirects disabled.
    def json_rpc(self, method: str, params: Optional[List[Any]] = None) -> Any:
        _require_http()
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}
        with httpx.Client(timeout=self.timeout, follow_redirects=False, trust_env=False) as client:
            data = self._bounded_json(
                client, "POST", f"{self.rpc_url}/", headers=self._base_headers(),
                max_bytes=MAX_RPC_RESPONSE_BYTES, json=payload,
            )
        if (not isinstance(data, dict) or data.get("jsonrpc") != "2.0"
                or type(data.get("id")) is not int or data["id"] != payload["id"]):
            raise RuntimeError("invalid JSON-RPC response envelope")
        error = data.get("error")
        if error is not None:
            # ZaraX includes result:null on error. Refuse contradictory responses.
            if (data.get("result") is not None or not isinstance(error, dict)
                    or type(error.get("code")) is not int
                    or not isinstance(error.get("message"), str)):
                raise RuntimeError("invalid JSON-RPC error envelope")
            raise RuntimeError("JSON-RPC returned an error")
        if "result" not in data:
            raise RuntimeError("invalid JSON-RPC response envelope")
        return data["result"]

    def verify_chain_identity(self, fingerprint: str) -> None:
        """Fail closed on an accidental wrong chain/anchor; not remote authentication."""
        if (not isinstance(fingerprint, str) or len(fingerprint) != 64
                or any(c not in "0123456789abcdef" for c in fingerprint)):
            raise RuntimeError("invalid pinned genesis identifier")
        result = self.get_json("/v1/chain/identity", max_bytes=4096)
        if (not isinstance(result, dict) or type(result.get("chain_id")) is not int
                or result["chain_id"] != self.chain_id
                or type(result.get("height")) is not int or result["height"] != 0
                or result.get("genesis_hash") != "0x" + fingerprint):
            raise RuntimeError("reported chain identity does not match pin")

    def get_json(self, path: str, max_bytes: Optional[int] = None) -> Any:
        _require_http()
        normalized = path if path.startswith("/") else f"/{path}"
        headers: Dict[str, str] = {}
        if self.api_key:
            headers["x-api-key"] = self.api_key
        budget = MAX_RPC_RESPONSE_BYTES if max_bytes is None else max_bytes
        with httpx.Client(timeout=self.timeout, follow_redirects=False, trust_env=False) as client:
            return self._bounded_json(
                client, "GET", f"{self.rpc_url}{normalized}",
                headers=headers, max_bytes=budget,
            )

    def post_signed(
        self,
        path: str,
        payload: Dict[str, Any],
        dry_run: Optional[bool] = None,
        before_send: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        normalized = path if path.startswith("/") else f"/{path}"
        # Monotonic dry_run: HTTP/callers may force dry_run=True, never False when client is dry_run=True.
        effective_dry_run = self.dry_run or bool(dry_run)
        if effective_dry_run:
            # Batch 49: a dry run must never produce a usable signature.
            # Previously this returned the signed headers + full payload,
            # i.e. a ready-to-replay request anyone holding the dry-run
            # response could POST for real. Do not sign at all; return
            # only an unsigned, redacted description (field names, no
            # values, no nonce/timestamp/signature).
            return {
                "dry_run": True,
                "unsigned": True,
                "method": "POST",
                "path": normalized,
                "signer": self.keypair.address,
                "chain_id": self.chain_id,
                "payload_keys": sorted(str(k) for k in payload.keys()),
                "payload_redacted": True,
            }
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        nonce = self.next_nonce()
        timestamp = int(time.time())
        headers = self.keypair.sign_http_headers(
            method="POST",
            path=normalized,
            body_bytes=body_bytes,
            nonce=nonce,
            timestamp=timestamp,
            api_key=self.api_key or None,
            chain_id=self.chain_id,
        )
        headers["content-type"] = "application/json"

        _require_http()
        prepared_op_id = None
        if before_send is not None:
            from challenge_journal import module_op_id
            prepared_op_id = module_op_id(normalized, body_bytes, headers)
            # Durable reservation must succeed before any network send.
            # If sending times out, this exact operation remains reserved.
            before_send(prepared_op_id)
        with httpx.Client(timeout=self.timeout, follow_redirects=False, trust_env=False) as client:
            if prepared_op_id is None:
                result = self._bounded_json(
                    client, "POST", f"{self.rpc_url}{normalized}", content=body_bytes,
                    headers=headers, max_bytes=MAX_RPC_RESPONSE_BYTES,
                )
                if not isinstance(result, dict):
                    raise RuntimeError("signed RPC response is not an object")
                return result
            # Journaled responses carry only a small receipt envelope.
            # Bound decoding and do not follow redirects or decompress data.
            headers["accept-encoding"] = "identity"
            deadline = time.monotonic() + self.timeout
            with self._rpc_stream(client, "POST", f"{self.rpc_url}{normalized}",
                                  content=body_bytes, headers=headers) as resp:
                if (resp.headers.get("x-nusa-module-op-id") != prepared_op_id
                        or resp.headers.get("content-encoding", "identity").lower() != "identity"):
                    raise RuntimeError("journaled module response identity/encoding unconfirmed")
                recv = bytearray()
                for chunk in resp.iter_bytes(chunk_size=16 * 1024):
                    if time.monotonic() >= deadline:
                        raise RuntimeError("journaled module response exceeded time budget")
                    if len(recv) + len(chunk) > 64 * 1024:
                        raise RuntimeError("journaled module response exceeded size budget")
                    recv.extend(chunk)
                result = _strict_rpc_json(recv)
                if not isinstance(result, dict) or result.get("module_op_id", prepared_op_id) != prepared_op_id:
                    raise RuntimeError("journaled module response identity unconfirmed")
                return {"success": result.get("success") is True,
                        "pending": resp.status_code == 202,
                        "module_op_id": prepared_op_id}

    # ----- L1 JSON-RPC helpers -----

    def get_balance(self, address: Optional[str] = None) -> int:
        target = address or self.keypair.address
        res = self.json_rpc("nusa_getBalance", [target])
        return int(res)

    def get_sequence(self, address: Optional[str] = None) -> int:
        target = address or self.keypair.address
        res = self.json_rpc("nusa_getSequence", [target])
        return int(res)

    def get_latest_block(self) -> Any:
        return self.json_rpc("nusa_getLatestBlock", [])

    def send_native_tx(
        self,
        to_addr: str,
        amount: int,
        fee: int = 1_000,
        sequence: Optional[int] = None,
        memo: bytes = b"",
        dry_run: Optional[bool] = None,
    ) -> Dict[str, Any]:
        effective_dry_run = self.dry_run or bool(dry_run)
        self.validate_recipient(to_addr, dry_run=effective_dry_run)
        seq = 0 if (effective_dry_run and sequence is None) else (
            self.get_sequence() if sequence is None else int(sequence)
        )
        if effective_dry_run:
            # Batch 49: never sign in dry-run. The old return carried
            # raw_hex, a fully signed tx anyone could broadcast via
            # nusa_sendRawTx, defeating the dry run. Validate the same
            # bounds signing would, then return the unsigned intent only.
            if int(amount) < 0 or int(fee) < 0 or int(seq) < 0:
                raise ValueError("amount/fee/sequence must be non-negative")
            return {
                "dry_run": True,
                "unsigned": True,
                "from": self.keypair.address,
                "to": to_addr,
                "amount": int(amount),
                "fee": int(fee),
                "sequence": int(seq),
                "chain_id": self.chain_id,
                "memo_len": len(memo or b""),
            }
        signed_tx = self.keypair.sign_native_tx(
            to_addr=to_addr,
            amount=amount,
            fee=fee,
            sequence=seq,
            memo=memo,
            chain_id=self.chain_id,
        )
        tx_hash = self.json_rpc("nusa_sendRawTx", [signed_tx.raw_hex])
        return {"dry_run": False, "tx_hash": tx_hash}

    # ----- L2 Rollups REST helpers -----

    def list_rollups(self) -> List[Dict[str, Any]]:
        res = self.get_json("/rollups", max_bytes=MAX_ROLLUP_RESPONSE_BYTES)
        if (not isinstance(res, dict) or res.get("success") is not True
                or res.get("error") is not None or not isinstance(res.get("data"), list)):
            raise RuntimeError("rollup snapshot unavailable or malformed")
        return res["data"]

    def get_rollup(self, rollup_id: str) -> Dict[str, Any]:
        safe_id = sanitize_path_segment(rollup_id, "rollup_id")
        res = self.get_json(f"/rollups/{safe_id}")
        return dict(res.get("data") or {})

    def get_rollup_state(self, rollup_id: str) -> Dict[str, Any]:
        safe_id = sanitize_path_segment(rollup_id, "rollup_id")
        res = self.get_json(f"/rollups/{safe_id}/state")
        return dict(res.get("data") or {})

    def get_rollup_batch(self, rollup_id: str, batch_id: int) -> Dict[str, Any]:
        safe_id = sanitize_path_segment(rollup_id, "rollup_id")
        res = self.get_json(f"/rollups/{safe_id}/batch/{int(batch_id)}")
        return dict(res.get("data") or {})

    def get_rollup_stats(self) -> Dict[str, Any]:
        res = self.get_json("/rollups/stats")
        return dict(res.get("data") or {})

    def submit_fraud_proof(
        self,
        rollup_id: str,
        batch_id: int,
        proof_bytes: bytes,
        dry_run: Optional[bool] = None,
    ) -> Dict[str, Any]:
        payload = {
            "rollup_id": rollup_id,
            "batch_id": int(batch_id),
            "proof": list(proof_bytes),
        }
        return self.post_signed("/rollups/proof/fraud", payload, dry_run=dry_run)

    def get_journaled_module_receipt(self, op_id: str) -> Dict[str, Any]:
        import re
        if not isinstance(op_id, str) or re.fullmatch(r"0x[0-9a-f]{64}", op_id) is None:
            raise ValueError("invalid local op id")
        result = self.get_json(f"/module/op/{op_id}", max_bytes=64 * 1024)
        return result if isinstance(result, dict) else {}

    def get_journaled_rollup_batch(self, rollup_id: str, batch_id: int) -> Dict[str, Any]:
        safe_id = sanitize_path_segment(rollup_id, "rollup_id")
        if type(batch_id) is not int or not 1 <= batch_id < 1 << 128:
            raise ValueError("invalid challenge batch id")
        result = self.get_json(f"/rollups/{safe_id}/batch/{batch_id}",
                               max_bytes=MAX_ROLLUP_RESPONSE_BYTES)
        if not isinstance(result, dict) or result.get("success") is not True or not isinstance(result.get("data"), dict):
            return {}
        return result["data"]

    def submit_journaled_fraud_proof(
        self, rollup_id: str, batch_id: int, proof_bytes: bytes,
        before_send: Callable[[str], None],
    ) -> Dict[str, Any]:
        sanitize_path_segment(rollup_id, "rollup_id")
        if type(batch_id) is not int or not 1 <= batch_id < 1 << 128:
            raise ValueError("invalid challenge batch id")
        if not self.dry_run and not callable(before_send):
            raise ValueError("live fraud requires a reservation")
        return self.post_signed("/rollups/proof/fraud", {
            "rollup_id": rollup_id, "batch_id": batch_id, "proof": list(proof_bytes),
        }, before_send=before_send)

    def submit_rollup_tx(
        self,
        rollup_id: str,
        to_addr: str,
        value: int,
        data: bytes = b"",
        dry_run: Optional[bool] = None,
    ) -> Dict[str, Any]:
        payload = {
            "rollup_id": rollup_id,
            "from": self.keypair.address,
            "to": to_addr,
            "value": int(value),
            "data": list(data),
        }
        return self.post_signed("/rollups/transaction/submit", payload, dry_run=dry_run)

    # ----- DEX & Oracle REST helpers -----

    def get_dex_pools(self) -> Dict[str, Any]:
        return dict(self.get_json("/dex/pools"))

    def get_dex_pool(self, pool_id: str) -> Dict[str, Any]:
        safe_pool = sanitize_path_segment(pool_id, "pool_id")
        return dict(self.get_json(f"/dex/pool/{safe_pool}"))

    def get_dex_quote(
        self, pool_id: str, token_in: str, amount_in: int
    ) -> Dict[str, Any]:
        safe_pool = sanitize_path_segment(pool_id, "pool_id")
        safe_token = sanitize_path_segment(token_in, "token_in")
        return dict(self.get_json(f"/dex/quote/{safe_pool}/{safe_token}/{int(amount_in)}"))

    def submit_dex_swap(
        self,
        pool_id: str,
        token_in: str,
        amount_in: int,
        min_amount_out: int = 1,
        dry_run: Optional[bool] = None,
    ) -> Dict[str, Any]:
        sanitize_path_segment(pool_id, "pool_id")
        sanitize_path_segment(token_in, "token_in")
        payload = {
            "pool_id": pool_id,
            "trader": self.keypair.address,
            "token_in": token_in,
            "amount_in": int(amount_in),
            "min_amount_out": int(min_amount_out),
        }
        return self.post_signed("/dex/swap", payload, dry_run=dry_run)

    def get_oracle_price(self, asset: str = "ZRAX") -> Dict[str, Any]:
        safe_asset = sanitize_path_segment(asset, "asset")
        return dict(self.get_json(f"/oracle/price?asset={safe_asset}"))
