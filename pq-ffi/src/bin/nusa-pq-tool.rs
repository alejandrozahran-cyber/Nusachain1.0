//! nusa-pq-tool — operator CLI consumer of the pq-ffi C ABI
//! (batch 7 production consumer).
//!
//! Operators use this to generate PQ keypairs and sign/verify
//! detached messages (e.g. validator/module-request payloads)
//! through exactly the exported `extern "C"` functions a C/Flutter
//! consumer calls — no separate crypto path.
//!
//! Usage:
//!   nusa-pq-tool keygen <scheme> <pubkey-file> <secret-file>
//!   nusa-pq-tool sign   <scheme> <secret-file> <message-file> <sig-file>
//!   nusa-pq-tool verify <scheme> <pubkey-file> <message-file> <sig-file>
//!
//! Schemes: ml-dsa-44|ml-dsa-65|ml-dsa-87|sphincs+-sha2-128f-simple|...
//! (see pq-ffi/README.md) plus `ed25519`.
//! Secret files are written 0600 on Unix and never printed.
//! Output files must be fresh; use a trusted directory and a new signature path.
//! Exit codes: 0 ok / verified, 1 verification failed, 2 usage/IO/FFI error.

use nusa_pq::{
    nusa_ed25519_keypair, nusa_ed25519_sign, nusa_ed25519_verify, nusa_pq_keypair, nusa_pq_sign,
    nusa_pq_verify, NUSA_PQ_OK, NUSA_PQ_VERIFY_FAILED,
};
use std::ffi::CString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn write_new(path: &Path, bytes: &[u8], secret: bool) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

// Resolve the existing parent before generating/signing. symlink_metadata
// refuses dangling symlinks too. create_new is still the final atomic
// non-overwrite guard, including races. A trusted directory is required.
fn fresh_output_path(raw: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    let name = path
        .file_name()
        .ok_or_else(|| "output requires a file name".to_string())?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let resolved = parent
        .canonicalize()
        .map_err(|e| format!("resolve output directory {raw}: {e}"))?
        .join(name);
    match std::fs::symlink_metadata(&resolved) {
        Ok(_) => Err(format!(
            "output path must be fresh; existing file preserved: {raw}"
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(resolved),
        Err(e) => Err(format!("inspect output path {raw}: {e}")),
    }
}

fn keygen(scheme: &str, pub_path: &str, sec_path: &str) -> Result<(), String> {
    let public_out = fresh_output_path(pub_path)?;
    let secret_out = fresh_output_path(sec_path)?;
    if public_out == secret_out {
        return Err(
            "key paths must be fresh and distinct; existing keys are preserved".to_string(),
        );
    }
    let mut pk = vec![0u8; 8192];
    let mut sk = zeroize::Zeroizing::new(vec![0u8; 8192]);
    let mut pk_len = pk.len() as u32;
    let mut sk_len = sk.len() as u32;
    let rc = if scheme == "ed25519" {
        nusa_ed25519_keypair(pk.as_mut_ptr(), &mut pk_len, sk.as_mut_ptr(), &mut sk_len)
    } else {
        let scheme_c = CString::new(scheme).map_err(|e| e.to_string())?;
        nusa_pq_keypair(
            scheme_c.as_ptr(),
            pk.as_mut_ptr(),
            &mut pk_len,
            sk.as_mut_ptr(),
            &mut sk_len,
        )
    };
    if rc != NUSA_PQ_OK {
        return Err(format!("keypair failed: FFI rc={rc} (unsupported scheme?)"));
    }
    pk.truncate(pk_len as usize);
    sk.truncate(sk_len as usize);
    write_new(&secret_out, &sk, true).map_err(|e| format!("write {sec_path}: {e}"))?;
    // A race/error creating the public output can leave a new private file.
    // Never erase it automatically; tell the operator where it remains.
    write_new(&public_out, &pk, false).map_err(|e| {
        format!("write {pub_path}: {e}; newly created secret remains at {sec_path}")
    })?;
    println!(
        "{scheme} keypair: pubkey {} B -> {pub_path}, secret {} B -> {sec_path} (0600)",
        pk.len(),
        sk.len()
    );
    Ok(())
}

fn sign(scheme: &str, sec_path: &str, msg_path: &str, sig_path: &str) -> Result<(), String> {
    let signature_out = fresh_output_path(sig_path)?;
    let sk = zeroize::Zeroizing::new(
        std::fs::read(sec_path).map_err(|e| format!("read {sec_path}: {e}"))?,
    );
    let msg = std::fs::read(msg_path).map_err(|e| format!("read {msg_path}: {e}"))?;
    let mut sig = vec![0u8; 65536];
    let mut sig_len = sig.len() as u32;
    let rc = if scheme == "ed25519" {
        nusa_ed25519_sign(
            msg.as_ptr(),
            msg.len() as u32,
            sk.as_ptr(),
            sk.len() as u32,
            sig.as_mut_ptr(),
            &mut sig_len,
        )
    } else {
        let scheme_c = CString::new(scheme).map_err(|e| e.to_string())?;
        nusa_pq_sign(
            scheme_c.as_ptr(),
            msg.as_ptr(),
            msg.len() as u32,
            sk.as_ptr(),
            sk.len() as u32,
            sig.as_mut_ptr(),
            &mut sig_len,
        )
    };
    if rc != NUSA_PQ_OK {
        return Err(format!("sign failed: FFI rc={rc}"));
    }
    sig.truncate(sig_len as usize);
    write_new(&signature_out, &sig, false).map_err(|e| format!("write {sig_path}: {e}"))?;
    println!("{scheme} signature {} B -> {sig_path}", sig.len());
    Ok(())
}

/// Ok(true) verified, Ok(false) verification failed.
fn verify(scheme: &str, pub_path: &str, msg_path: &str, sig_path: &str) -> Result<bool, String> {
    let pk = std::fs::read(pub_path).map_err(|e| format!("read {pub_path}: {e}"))?;
    let msg = std::fs::read(msg_path).map_err(|e| format!("read {msg_path}: {e}"))?;
    let sig = std::fs::read(sig_path).map_err(|e| format!("read {sig_path}: {e}"))?;
    let rc = if scheme == "ed25519" {
        nusa_ed25519_verify(
            msg.as_ptr(),
            msg.len() as u32,
            pk.as_ptr(),
            pk.len() as u32,
            sig.as_ptr(),
            sig.len() as u32,
        )
    } else {
        let scheme_c = CString::new(scheme).map_err(|e| e.to_string())?;
        nusa_pq_verify(
            scheme_c.as_ptr(),
            msg.as_ptr(),
            msg.len() as u32,
            pk.as_ptr(),
            pk.len() as u32,
            sig.as_ptr(),
            sig.len() as u32,
        )
    };
    match rc {
        NUSA_PQ_OK => Ok(true),
        NUSA_PQ_VERIFY_FAILED => Ok(false),
        other => Err(format!("verify error: FFI rc={other}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: nusa-pq-tool keygen|sign|verify <scheme> <files...>";
    let result: Result<bool, String> = match args.get(1).map(String::as_str) {
        Some("keygen") if args.len() == 5 => keygen(&args[2], &args[3], &args[4]).map(|()| true),
        Some("sign") if args.len() == 6 => {
            sign(&args[2], &args[3], &args[4], &args[5]).map(|()| true)
        }
        Some("verify") if args.len() == 6 => verify(&args[2], &args[3], &args[4], &args[5]),
        _ => Err(usage.to_string()),
    };
    match result {
        Ok(true) => {
            if args.get(1).map(String::as_str) == Some("verify") {
                println!("verify: OK");
            }
            ExitCode::from(0)
        }
        Ok(false) => {
            println!("verify: FAILED");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("nusa-pq-tool: {e}");
            ExitCode::from(2)
        }
    }
}
