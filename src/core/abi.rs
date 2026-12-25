//! Typed contract ABI: deploy-time method registration plus a
//! deterministic binary encoding for call arguments and return
//! values (batch 9, part C).
//!
//! Before this, contract calls were zero-parameter only: the WASM
//! entrypoint took no input and non-empty `params` were rejected.
//! Now a contract may register an ABI at deploy time
//! ([`ContractAbi`]: method name -> typed params + optional typed
//! return). A typed call encodes its arguments into one calldata
//! blob, the host hands that blob to the WASM module through the
//! `nusa.input_len` / `nusa.input_read` host imports (see
//! `src/vm/wasm.rs`), the module dispatches on the method name
//! inside the blob, and it returns its result by pointing at an
//! encoded return blob with the pre-existing `(ptr, len)` return
//! convention. Contracts deployed without an ABI keep the old
//! zero-parameter behaviour exactly.
//!
//! # Wire format (version 1, all integers little-endian)
//!
//! Calldata blob:
//! ```text
//! [0x01 version]
//! [u16 method_name_len][method name, UTF-8]
//! [u16 arg_count]
//! [arg 0][arg 1]...            each arg = [u8 type tag][payload]
//! ```
//! Return blob:
//! ```text
//! [0x01 version][u8 type tag][payload]     (tag 0x00 = void, no payload)
//! ```
//! Type tags and payloads:
//! ```text
//! 0x00 void     (return only, no payload)
//! 0x01 u64      8 bytes LE
//! 0x02 i64      8 bytes LE (two's complement)
//! 0x03 bool     1 byte, 0x00 or 0x01 (anything else is invalid)
//! 0x04 string   u32 byte length + UTF-8 bytes
//! 0x05 bytes    u32 byte length + raw bytes
//! 0x06 address  32 raw bytes (pubkey / address hash)
//! ```
//! The encoding is canonical: one value has exactly one encoding,
//! decoders reject trailing bytes, unknown tags, over-long
//! lengths, and non-UTF-8 strings, so a blob either decodes to
//! exactly the declared types or is rejected.
//!
//! JSON mapping (for RPC): `u64`/`i64` are JSON numbers (or decimal
//! strings, for values beyond f64 integer precision), `bool` is a
//! JSON bool, `string` is a JSON string, `bytes`/`address` are hex
//! strings (`0x` prefix optional on input, always emitted; a byte
//! array of numbers is also accepted for `bytes`).

use std::fmt;

use serde::{Deserialize, Serialize};

/// Wire-format version byte prefixing every calldata/return blob.
pub const ABI_FORMAT_VERSION: u8 = 0x01;
/// Max methods in one contract ABI.
pub const MAX_ABI_METHODS: usize = 64;
/// Max params on one method.
pub const MAX_ABI_PARAMS: usize = 32;
/// Max byte length of a `string`/`bytes` value.
pub const MAX_ABI_VALUE_BYTES: usize = 64 * 1024;
/// Max total calldata blob size accepted/produced.
pub const MAX_CALLDATA_BYTES: usize = 256 * 1024;
/// Byte length of an `address` value.
pub const ABI_ADDRESS_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AbiType {
    U64,
    I64,
    Bool,
    String,
    Bytes,
    Address,
}

impl AbiType {
    pub fn tag(self) -> u8 {
        match self {
            AbiType::U64 => 0x01,
            AbiType::I64 => 0x02,
            AbiType::Bool => 0x03,
            AbiType::String => 0x04,
            AbiType::Bytes => 0x05,
            AbiType::Address => 0x06,
        }
    }

    pub fn from_tag(tag: u8) -> Option<AbiType> {
        match tag {
            0x01 => Some(AbiType::U64),
            0x02 => Some(AbiType::I64),
            0x03 => Some(AbiType::Bool),
            0x04 => Some(AbiType::String),
            0x05 => Some(AbiType::Bytes),
            0x06 => Some(AbiType::Address),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            AbiType::U64 => "u64",
            AbiType::I64 => "i64",
            AbiType::Bool => "bool",
            AbiType::String => "string",
            AbiType::Bytes => "bytes",
            AbiType::Address => "address",
        }
    }

    pub fn parse(name: &str) -> Result<AbiType, AbiError> {
        match name {
            "u64" => Ok(AbiType::U64),
            "i64" => Ok(AbiType::I64),
            "bool" => Ok(AbiType::Bool),
            "string" => Ok(AbiType::String),
            "bytes" => Ok(AbiType::Bytes),
            "address" | "pubkey" => Ok(AbiType::Address),
            other => Err(AbiError::InvalidAbi(format!("unknown ABI type {other:?}"))),
        }
    }
}

impl fmt::Display for AbiType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbiValue {
    U64(u64),
    I64(i64),
    Bool(bool),
    String(String),
    Bytes(Vec<u8>),
    Address([u8; ABI_ADDRESS_BYTES]),
}

impl AbiValue {
    pub fn ty(&self) -> AbiType {
        match self {
            AbiValue::U64(_) => AbiType::U64,
            AbiValue::I64(_) => AbiType::I64,
            AbiValue::Bool(_) => AbiType::Bool,
            AbiValue::String(_) => AbiType::String,
            AbiValue::Bytes(_) => AbiType::Bytes,
            AbiValue::Address(_) => AbiType::Address,
        }
    }

    /// Convert a JSON-ish value to this declared type, rejecting
    /// anything that does not fit (wrong JSON kind, negative or
    /// overflowing integer, malformed hex, wrong address length).
    pub fn from_json(ty: AbiType, value: &serde_json::Value) -> Result<AbiValue, AbiError> {
        let mismatch = |detail: &str| AbiError::TypeMismatch {
            expected: ty,
            detail: detail.to_string(),
        };
        match ty {
            AbiType::U64 => {
                if let Some(n) = value.as_u64() {
                    Ok(AbiValue::U64(n))
                } else if let Some(s) = value.as_str() {
                    s.parse::<u64>()
                        .map(AbiValue::U64)
                        .map_err(|_| mismatch("not a valid u64 decimal string"))
                } else {
                    Err(mismatch(
                        "expected a non-negative integer or decimal string",
                    ))
                }
            }
            AbiType::I64 => {
                if let Some(n) = value.as_i64() {
                    Ok(AbiValue::I64(n))
                } else if let Some(s) = value.as_str() {
                    s.parse::<i64>()
                        .map(AbiValue::I64)
                        .map_err(|_| mismatch("not a valid i64 decimal string"))
                } else {
                    Err(mismatch("expected an integer or decimal string"))
                }
            }
            AbiType::Bool => value
                .as_bool()
                .map(AbiValue::Bool)
                .ok_or_else(|| mismatch("expected a JSON bool")),
            AbiType::String => value
                .as_str()
                .map(|s| AbiValue::String(s.to_string()))
                .ok_or_else(|| mismatch("expected a JSON string")),
            AbiType::Bytes => {
                if let Some(s) = value.as_str() {
                    parse_hex(s).map(AbiValue::Bytes).map_err(|e| mismatch(&e))
                } else if let Some(items) = value.as_array() {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        let n = item
                            .as_u64()
                            .filter(|n| *n <= 255)
                            .ok_or_else(|| mismatch("byte array entries must be 0..=255"))?;
                        out.push(n as u8);
                    }
                    Ok(AbiValue::Bytes(out))
                } else {
                    Err(mismatch("expected a hex string or byte array"))
                }
            }
            AbiType::Address => {
                let s = value
                    .as_str()
                    .ok_or_else(|| mismatch("expected a hex string"))?;
                let bytes = parse_hex(s).map_err(|e| mismatch(&e))?;
                let addr: [u8; ABI_ADDRESS_BYTES] = bytes.try_into().map_err(|b: Vec<u8>| {
                    mismatch(&format!(
                        "address must be {ABI_ADDRESS_BYTES} bytes, got {}",
                        b.len()
                    ))
                })?;
                Ok(AbiValue::Address(addr))
            }
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        match self {
            AbiValue::U64(n) => serde_json::json!(*n),
            AbiValue::I64(n) => serde_json::json!(*n),
            AbiValue::Bool(b) => serde_json::json!(*b),
            AbiValue::String(s) => serde_json::json!(s),
            AbiValue::Bytes(b) => serde_json::json!(format!("0x{}", hex::encode(b))),
            AbiValue::Address(a) => serde_json::json!(format!("0x{}", hex::encode(a))),
        }
    }
}

fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let stripped = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if !stripped.len().is_multiple_of(2) {
        return Err("hex string must have an even number of digits".to_string());
    }
    hex::decode(stripped).map_err(|e| format!("invalid hex: {e}"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbiParam {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: AbiType,
}

impl AbiParam {
    pub fn new(name: &str, ty: AbiType) -> AbiParam {
        AbiParam {
            name: name.to_string(),
            ty,
        }
    }
}

/// One registered method: `name(params...) -> returns`
/// (`returns: None` = void).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodAbi {
    pub name: String,
    #[serde(default)]
    pub params: Vec<AbiParam>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns: Option<AbiType>,
}

impl MethodAbi {
    pub fn new(name: &str, params: Vec<AbiParam>, returns: Option<AbiType>) -> MethodAbi {
        MethodAbi {
            name: name.to_string(),
            params,
            returns,
        }
    }

    pub fn param_types(&self) -> Vec<AbiType> {
        self.params.iter().map(|p| p.ty).collect()
    }
}

/// The ABI registered for a contract at deploy time. An empty ABI
/// means the legacy zero-parameter behaviour.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractAbi {
    #[serde(default)]
    pub methods: Vec<MethodAbi>,
}

impl ContractAbi {
    pub fn new(methods: Vec<MethodAbi>) -> ContractAbi {
        ContractAbi { methods }
    }

    pub fn is_empty(&self) -> bool {
        self.methods.is_empty()
    }

    pub fn method(&self, name: &str) -> Option<&MethodAbi> {
        self.methods.iter().find(|m| m.name == name)
    }

    /// Structural validation done at deploy time: bounded sizes,
    /// non-empty unique method/param names. Method names are the
    /// dispatch keys inside calldata, so duplicates would be
    /// ambiguous and are rejected.
    pub fn validate(&self) -> Result<(), AbiError> {
        if self.methods.len() > MAX_ABI_METHODS {
            return Err(AbiError::InvalidAbi(format!(
                "too many methods ({} > {MAX_ABI_METHODS})",
                self.methods.len()
            )));
        }
        for (i, method) in self.methods.iter().enumerate() {
            if method.name.is_empty() || method.name.len() > u16::MAX as usize {
                return Err(AbiError::InvalidAbi(
                    "method name is empty or too long".into(),
                ));
            }
            if self.methods[..i].iter().any(|m| m.name == method.name) {
                return Err(AbiError::InvalidAbi(format!(
                    "duplicate method name {:?}",
                    method.name
                )));
            }
            if method.params.len() > MAX_ABI_PARAMS {
                return Err(AbiError::InvalidAbi(format!(
                    "method {:?} has too many params ({} > {MAX_ABI_PARAMS})",
                    method.name,
                    method.params.len()
                )));
            }
            for (j, param) in method.params.iter().enumerate() {
                if param.name.is_empty() {
                    return Err(AbiError::InvalidAbi(format!(
                        "method {:?} has an unnamed param",
                        method.name
                    )));
                }
                if method.params[..j].iter().any(|p| p.name == param.name) {
                    return Err(AbiError::InvalidAbi(format!(
                        "method {:?} has duplicate param name {:?}",
                        method.name, param.name
                    )));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbiError {
    /// The ABI definition itself is malformed (deploy time).
    InvalidAbi(String),
    /// Method is not registered in the contract's ABI.
    UnknownMethod(String),
    /// Wrong number of arguments for the method.
    ArgCount {
        method: String,
        expected: usize,
        got: usize,
    },
    /// A value does not fit its declared type.
    TypeMismatch { expected: AbiType, detail: String },
    /// A calldata/return blob does not decode as declared.
    Malformed(String),
}

impl fmt::Display for AbiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AbiError::InvalidAbi(msg) => write!(f, "invalid contract ABI: {msg}"),
            AbiError::UnknownMethod(name) => {
                write!(
                    f,
                    "unknown ABI method {name:?} (not registered at deploy time)"
                )
            }
            AbiError::ArgCount {
                method,
                expected,
                got,
            } => {
                write!(
                    f,
                    "method {method:?} expects {expected} argument(s), got {got}"
                )
            }
            AbiError::TypeMismatch { expected, detail } => {
                write!(f, "ABI type mismatch: expected {expected}, {detail}")
            }
            AbiError::Malformed(msg) => write!(f, "malformed ABI data: {msg}"),
        }
    }
}

impl std::error::Error for AbiError {}

fn encode_value(declared: AbiType, value: &AbiValue, out: &mut Vec<u8>) -> Result<(), AbiError> {
    if value.ty() != declared {
        return Err(AbiError::TypeMismatch {
            expected: declared,
            detail: format!("got a {} value", value.ty()),
        });
    }
    out.push(declared.tag());
    match value {
        AbiValue::U64(n) => out.extend_from_slice(&n.to_le_bytes()),
        AbiValue::I64(n) => out.extend_from_slice(&n.to_le_bytes()),
        AbiValue::Bool(b) => out.push(u8::from(*b)),
        AbiValue::String(s) => {
            if s.len() > MAX_ABI_VALUE_BYTES {
                return Err(AbiError::Malformed(format!(
                    "string value exceeds {MAX_ABI_VALUE_BYTES} bytes"
                )));
            }
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        AbiValue::Bytes(b) => {
            if b.len() > MAX_ABI_VALUE_BYTES {
                return Err(AbiError::Malformed(format!(
                    "bytes value exceeds {MAX_ABI_VALUE_BYTES} bytes"
                )));
            }
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
        AbiValue::Address(a) => out.extend_from_slice(a),
    }
    Ok(())
}

/// Encode the argument list for `method` into a calldata blob,
/// checking count and every value against the declared types.
pub fn encode_call(method: &MethodAbi, args: &[AbiValue]) -> Result<Vec<u8>, AbiError> {
    if args.len() != method.params.len() {
        return Err(AbiError::ArgCount {
            method: method.name.clone(),
            expected: method.params.len(),
            got: args.len(),
        });
    }
    let mut out = vec![ABI_FORMAT_VERSION];
    out.extend_from_slice(&(method.name.len() as u16).to_le_bytes());
    out.extend_from_slice(method.name.as_bytes());
    out.extend_from_slice(&(args.len() as u16).to_le_bytes());
    for (param, arg) in method.params.iter().zip(args) {
        encode_value(param.ty, arg, &mut out).map_err(|e| match e {
            AbiError::TypeMismatch { expected, detail } => AbiError::TypeMismatch {
                expected,
                detail: format!("param {:?}: {detail}", param.name),
            },
            other => other,
        })?;
    }
    if out.len() > MAX_CALLDATA_BYTES {
        return Err(AbiError::Malformed(format!(
            "calldata exceeds {MAX_CALLDATA_BYTES} bytes"
        )));
    }
    Ok(out)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], AbiError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| AbiError::Malformed("unexpected end of data".into()))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, AbiError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, AbiError> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().expect("2 bytes"),
        ))
    }

    fn u32(&mut self) -> Result<u32, AbiError> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }

    fn finish(&self) -> Result<(), AbiError> {
        if self.pos != self.bytes.len() {
            return Err(AbiError::Malformed(format!(
                "{} trailing byte(s) after value",
                self.bytes.len() - self.pos
            )));
        }
        Ok(())
    }
}

fn decode_value(reader: &mut Reader<'_>, declared: AbiType) -> Result<AbiValue, AbiError> {
    let tag = reader.u8()?;
    let actual = AbiType::from_tag(tag)
        .ok_or_else(|| AbiError::Malformed(format!("unknown type tag 0x{tag:02x}")))?;
    if actual != declared {
        return Err(AbiError::TypeMismatch {
            expected: declared,
            detail: format!("encoded value is {actual}"),
        });
    }
    Ok(match declared {
        AbiType::U64 => AbiValue::U64(u64::from_le_bytes(
            reader.take(8)?.try_into().expect("8 bytes"),
        )),
        AbiType::I64 => AbiValue::I64(i64::from_le_bytes(
            reader.take(8)?.try_into().expect("8 bytes"),
        )),
        AbiType::Bool => match reader.u8()? {
            0 => AbiValue::Bool(false),
            1 => AbiValue::Bool(true),
            other => {
                return Err(AbiError::Malformed(format!(
                    "bool payload must be 0x00 or 0x01, got 0x{other:02x}"
                )))
            }
        },
        AbiType::String => {
            let len = reader.u32()? as usize;
            if len > MAX_ABI_VALUE_BYTES {
                return Err(AbiError::Malformed(format!(
                    "string length {len} exceeds {MAX_ABI_VALUE_BYTES}"
                )));
            }
            let raw = reader.take(len)?;
            AbiValue::String(
                String::from_utf8(raw.to_vec())
                    .map_err(|_| AbiError::Malformed("string payload is not UTF-8".into()))?,
            )
        }
        AbiType::Bytes => {
            let len = reader.u32()? as usize;
            if len > MAX_ABI_VALUE_BYTES {
                return Err(AbiError::Malformed(format!(
                    "bytes length {len} exceeds {MAX_ABI_VALUE_BYTES}"
                )));
            }
            AbiValue::Bytes(reader.take(len)?.to_vec())
        }
        AbiType::Address => {
            let raw = reader.take(ABI_ADDRESS_BYTES)?;
            AbiValue::Address(raw.try_into().expect("32 bytes"))
        }
    })
}

/// Decode a calldata blob against a registered ABI, returning the
/// method it names and its typed arguments. This is the exact
/// inverse of [`encode_call`] and is what the host uses to validate
/// raw (hex) params before execution; a contract-side decoder would
/// implement the same format.
pub fn decode_call<'a>(
    abi: &'a ContractAbi,
    calldata: &[u8],
) -> Result<(&'a MethodAbi, Vec<AbiValue>), AbiError> {
    if calldata.len() > MAX_CALLDATA_BYTES {
        return Err(AbiError::Malformed(format!(
            "calldata exceeds {MAX_CALLDATA_BYTES} bytes"
        )));
    }
    let mut reader = Reader {
        bytes: calldata,
        pos: 0,
    };
    let version = reader.u8()?;
    if version != ABI_FORMAT_VERSION {
        return Err(AbiError::Malformed(format!(
            "unsupported ABI format version 0x{version:02x}"
        )));
    }
    let name_len = reader.u16()? as usize;
    let name = String::from_utf8(reader.take(name_len)?.to_vec())
        .map_err(|_| AbiError::Malformed("method name is not UTF-8".into()))?;
    let method = abi
        .method(&name)
        .ok_or_else(|| AbiError::UnknownMethod(name.clone()))?;
    let arg_count = reader.u16()? as usize;
    if arg_count != method.params.len() {
        return Err(AbiError::ArgCount {
            method: name,
            expected: method.params.len(),
            got: arg_count,
        });
    }
    let mut args = Vec::with_capacity(arg_count);
    for param in &method.params {
        args.push(decode_value(&mut reader, param.ty)?);
    }
    reader.finish()?;
    Ok((method, args))
}

/// Encode a return value (`None` = void) into a return blob. The
/// contract writes this blob into its memory and returns
/// `(ptr, len)`; provided here as the reference encoding.
pub fn encode_return(
    declared: Option<AbiType>,
    value: Option<&AbiValue>,
) -> Result<Vec<u8>, AbiError> {
    let mut out = vec![ABI_FORMAT_VERSION];
    match (declared, value) {
        (None, None) => out.push(0x00),
        (Some(ty), Some(value)) => encode_value(ty, value, &mut out)?,
        (Some(ty), None) => {
            return Err(AbiError::TypeMismatch {
                expected: ty,
                detail: "missing return value".into(),
            })
        }
        (None, Some(value)) => {
            return Err(AbiError::Malformed(format!(
                "void method returned a {} value",
                value.ty()
            )))
        }
    }
    Ok(out)
}

/// Decode a return blob produced by a contract against the
/// method's declared return type. A void method may return an
/// empty blob or the explicit void blob; anything else (including
/// the legacy `ok` / `ok:N` bytes) is rejected rather than guessed.
pub fn decode_return(declared: Option<AbiType>, blob: &[u8]) -> Result<Option<AbiValue>, AbiError> {
    if declared.is_none() && blob.is_empty() {
        return Ok(None);
    }
    let mut reader = Reader {
        bytes: blob,
        pos: 0,
    };
    let version = reader.u8()?;
    if version != ABI_FORMAT_VERSION {
        return Err(AbiError::Malformed(format!(
            "unsupported ABI format version 0x{version:02x} in return data"
        )));
    }
    match declared {
        None => {
            let tag = reader.u8()?;
            if tag != 0x00 {
                return Err(AbiError::Malformed(format!(
                    "void method returned type tag 0x{tag:02x}"
                )));
            }
            reader.finish()?;
            Ok(None)
        }
        Some(ty) => {
            let value = decode_value(&mut reader, ty)?;
            reader.finish()?;
            Ok(Some(value))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_abi() -> ContractAbi {
        ContractAbi::new(vec![
            MethodAbi::new(
                "configure",
                vec![
                    AbiParam::new("amount", AbiType::U64),
                    AbiParam::new("delta", AbiType::I64),
                    AbiParam::new("enabled", AbiType::Bool),
                    AbiParam::new("label", AbiType::String),
                    AbiParam::new("blob", AbiType::Bytes),
                    AbiParam::new("owner", AbiType::Address),
                ],
                Some(AbiType::Bool),
            ),
            MethodAbi::new("ping", vec![], None),
        ])
    }

    #[test]
    fn roundtrip_all_types_through_calldata_and_return() {
        let abi = sample_abi();
        let method = abi.method("configure").unwrap();
        let args = vec![
            AbiValue::U64(u64::MAX),
            AbiValue::I64(-42),
            AbiValue::Bool(true),
            AbiValue::String("halo 🌍".to_string()),
            AbiValue::Bytes(vec![0, 1, 2, 255]),
            AbiValue::Address([7u8; 32]),
        ];
        let calldata = encode_call(method, &args).unwrap();
        // Deterministic: encoding twice gives identical bytes.
        assert_eq!(calldata, encode_call(method, &args).unwrap());
        let (decoded_method, decoded_args) = decode_call(&abi, &calldata).unwrap();
        assert_eq!(decoded_method.name, "configure");
        assert_eq!(decoded_args, args);

        for value in &args {
            let blob = encode_return(Some(value.ty()), Some(value)).unwrap();
            assert_eq!(
                decode_return(Some(value.ty()), &blob).unwrap(),
                Some(value.clone())
            );
        }
        let void = encode_return(None, None).unwrap();
        assert_eq!(decode_return(None, &void).unwrap(), None);
        assert_eq!(decode_return(None, &[]).unwrap(), None);
    }

    #[test]
    fn type_mismatch_and_arg_count_are_rejected() {
        let abi = sample_abi();
        let method = abi.method("configure").unwrap();
        // Bool where u64 declared (first param).
        let mut args = vec![
            AbiValue::Bool(true),
            AbiValue::I64(0),
            AbiValue::Bool(false),
            AbiValue::String(String::new()),
            AbiValue::Bytes(vec![]),
            AbiValue::Address([0u8; 32]),
        ];
        assert!(matches!(
            encode_call(method, &args),
            Err(AbiError::TypeMismatch {
                expected: AbiType::U64,
                ..
            })
        ));
        args.truncate(2);
        assert_eq!(
            encode_call(method, &args),
            Err(AbiError::ArgCount {
                method: "configure".into(),
                expected: 6,
                got: 2
            })
        );
        // JSON side: negative / float / wrong kind for u64, short address.
        assert!(AbiValue::from_json(AbiType::U64, &serde_json::json!(-1)).is_err());
        assert!(AbiValue::from_json(AbiType::U64, &serde_json::json!(1.5)).is_err());
        assert!(AbiValue::from_json(AbiType::Bool, &serde_json::json!("yes")).is_err());
        assert!(AbiValue::from_json(AbiType::Address, &serde_json::json!("0x1234")).is_err());
        assert_eq!(
            AbiValue::from_json(AbiType::U64, &serde_json::json!("18446744073709551615")).unwrap(),
            AbiValue::U64(u64::MAX)
        );
        assert_eq!(
            AbiValue::from_json(AbiType::Bytes, &serde_json::json!("0xdead")).unwrap(),
            AbiValue::Bytes(vec![0xde, 0xad])
        );
    }

    #[test]
    fn unknown_method_and_malformed_blobs_are_rejected() {
        let abi = sample_abi();
        let ghost = MethodAbi::new("ghost", vec![], None);
        let calldata = encode_call(&ghost, &[]).unwrap();
        assert_eq!(
            decode_call(&abi, &calldata),
            Err(AbiError::UnknownMethod("ghost".into()))
        );
        // Trailing bytes, bad version, bad bool payload, wrong tag.
        let ping = abi.method("ping").unwrap();
        let mut blob = encode_call(ping, &[]).unwrap();
        blob.push(0);
        assert!(matches!(
            decode_call(&abi, &blob),
            Err(AbiError::Malformed(_))
        ));
        assert!(matches!(
            decode_return(Some(AbiType::U64), b"ok:7"),
            Err(AbiError::Malformed(_))
        ));
        assert!(matches!(
            decode_return(Some(AbiType::Bool), &[ABI_FORMAT_VERSION, 0x03, 0x02]),
            Err(AbiError::Malformed(_))
        ));
        assert!(matches!(
            decode_return(
                Some(AbiType::U64),
                &[ABI_FORMAT_VERSION, 0x02, 0, 0, 0, 0, 0, 0, 0, 0]
            ),
            Err(AbiError::TypeMismatch {
                expected: AbiType::U64,
                ..
            })
        ));
    }

    #[test]
    fn abi_validation_rejects_duplicates() {
        let dup = ContractAbi::new(vec![
            MethodAbi::new("run_it", vec![], None),
            MethodAbi::new("run_it", vec![], None),
        ]);
        assert!(matches!(dup.validate(), Err(AbiError::InvalidAbi(_))));
        assert!(sample_abi().validate().is_ok());
        assert!(ContractAbi::default().validate().is_ok());
    }

    #[test]
    fn abi_json_shape_roundtrips() {
        // The shape RPC is expected to accept at deploy time.
        let json = serde_json::json!({
            "methods": [{
                "name": "transfer",
                "params": [
                    {"name": "to", "type": "address"},
                    {"name": "amount", "type": "u64"}
                ],
                "returns": "bool"
            }]
        });
        let abi: ContractAbi = serde_json::from_value(json).unwrap();
        assert_eq!(abi.methods[0].params[0].ty, AbiType::Address);
        assert_eq!(abi.methods[0].returns, Some(AbiType::Bool));
        let back = serde_json::to_value(&abi).unwrap();
        assert_eq!(back["methods"][0]["params"][1]["type"], "u64");
    }
}
