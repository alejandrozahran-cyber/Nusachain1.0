#![recursion_limit = "256"]

pub mod core;
// Exposed for core::contract, which executes deployed bytecode
// through the same sandboxed WasmVM as the RPC wasm routes.
pub mod crypto;
pub mod vm;
