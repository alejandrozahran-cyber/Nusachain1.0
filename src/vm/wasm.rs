use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::PrimeField;
use ark_poly::univariate::DensePolynomial;
use ark_poly::{DenseUVPolynomial, Polynomial};
use ark_poly_commit::kzg10::{KZG10, Powers, UniversalParams};
use ark_serialize::CanonicalSerialize;
use ark_std::borrow::Cow;
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use wasmtime::{Config, Engine, Func, Instance, Module, Store, StoreLimits, StoreLimitsBuilder, Val};

pub const MAX_WASM_BYTECODE_BYTES: usize = 512 * 1024;
pub const MAX_WASM_MEMORY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_WASM_OUTPUT_BYTES: usize = 64 * 1024;
pub const DEFAULT_WASM_FUEL: u64 = 1_000_000;

struct WasmStoreState {
    limits: StoreLimits,
}

pub struct WasmVM {
    engine: Engine,
    instances: HashMap<String, Vec<u8>>,
    commitments: HashMap<String, Vec<u8>>,
    gas_limit: u64,
}

impl WasmVM {
    pub fn new(gas_limit: u64) -> Self {
        let mut config = Config::new();
        config.consume_fuel(true);
        config.cranelift_nan_canonicalization(true);
        let engine = Engine::new(&config).expect("failed to initialize sandboxed WasmVM engine");
        WasmVM {
            engine,
            instances: HashMap::new(),
            commitments: HashMap::new(),
            gas_limit: if gas_limit == 0 { DEFAULT_WASM_FUEL } else { gas_limit },
        }
    }

    pub fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    pub fn deploy_contract(&mut self, code: Vec<u8>) -> String {
        let contract_id = format!("wasm_{}", self.instances.len());
        let commitment = kzg_commitment(&code).unwrap_or_default();
        self.instances.insert(contract_id.clone(), code);
        self.commitments.insert(contract_id.clone(), commitment.clone());
        let commit_preview = if commitment.is_empty() {
            "kzg_unavailable".to_string()
        } else {
            let hex_commit = hex::encode(commitment);
            format!("kzg_{}...", &hex_commit[..hex_commit.len().min(12)])
        };
        println!("📦 WASM contract deployed: {} ({})", contract_id, commit_preview);
        contract_id
    }

    pub fn load_contract(&mut self, contract_id: String, code: Vec<u8>, commitment: Vec<u8>) {
        let commit = if commitment.is_empty() {
            kzg_commitment(&code).unwrap_or_default()
        } else {
            commitment
        };
        self.instances.insert(contract_id.clone(), code);
        self.commitments.insert(contract_id.clone(), commit);
    }

    pub fn get_contract_code_and_engine(
        &self,
        contract_id: &str,
    ) -> Result<(Engine, Vec<u8>), String> {
        let code = self
            .instances
            .get(contract_id)
            .cloned()
            .ok_or_else(|| "Contract not found".to_string())?;
        Ok((self.engine.clone(), code))
    }

    pub fn execute_code(
        engine: &Engine,
        contract_id: &str,
        code: &[u8],
        method: &str,
        params: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        Self::execute_code_with_fuel(engine, contract_id, code, method, params, DEFAULT_WASM_FUEL)
    }

    pub fn execute_code_with_fuel(
        engine: &Engine,
        contract_id: &str,
        code: &[u8],
        method: &str,
        _params: Vec<u8>,
        fuel_limit: u64,
    ) -> Result<Vec<u8>, String> {
        if code.len() > MAX_WASM_BYTECODE_BYTES {
            return Err(format!(
                "WASM bytecode exceeds maximum size ({} > {} bytes)",
                code.len(),
                MAX_WASM_BYTECODE_BYTES
            ));
        }
        println!("⚡ Executing WASM: {}::{} (fuel={})", contract_id, method, fuel_limit);

        let module = Module::from_binary(engine, code)
            .map_err(|err| format!("wasm module error: {err}"))?;
        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_WASM_MEMORY_BYTES)
            .memories(1)
            .tables(4)
            .table_elements(10_000)
            .instances(10)
            .build();
        let mut store = Store::new(engine, WasmStoreState { limits });
        store.limiter(|state| &mut state.limits);
        store
            .add_fuel(fuel_limit)
            .map_err(|err| format!("wasm fuel setup error: {err}"))?;
        let instance = Instance::new(&mut store, &module, &[])
            .map_err(|err| format!("wasm instantiate error: {err}"))?;

        let entry = instance
            .get_func(&mut store, "nusa_execute")
            .or_else(|| instance.get_func(&mut store, "run"));

        if let Some(func) = entry {
            return execute_entry(&mut store, &instance, func);
        }

        if let Some(func) = instance.get_func(&mut store, "_start") {
            func.call(&mut store, &[], &mut [])
                .map_err(|err| format!("wasm _start error: {err}"))?;
            return Ok(b"ok".to_vec());
        }

        Err("No entrypoint found (expected nusa_execute, run, or _start)".to_string())
    }

    pub fn execute(&self, contract_id: &str, method: &str, params: Vec<u8>) -> Result<Vec<u8>, String> {
        let code = self
            .instances
            .get(contract_id)
            .ok_or_else(|| "Contract not found".to_string())?;
        Self::execute_code_with_fuel(&self.engine, contract_id, code, method, params, self.gas_limit)
    }

    pub fn get_contract_count(&self) -> usize {
        self.instances.len()
    }

    pub fn get_contract_commitment(&self, contract_id: &str) -> Option<&[u8]> {
        self.commitments.get(contract_id).map(|bytes| bytes.as_slice())
    }
}

fn execute_entry(
    store: &mut Store<WasmStoreState>,
    instance: &Instance,
    func: Func,
) -> Result<Vec<u8>, String> {
    let ty = func.ty(&*store);
    if ty.params().len() != 0 {
        return Err("Entrypoint must take zero params".to_string());
    }

    let mut results = vec![Val::I32(0); ty.results().len()];
    func.call(&mut *store, &[], &mut results)
        .map_err(|err| format!("wasm call error: {err}"))?;

    match results.as_slice() {
        [] => Ok(b"ok".to_vec()),
        [Val::I32(code)] => Ok(format!("ok:{code}").into_bytes()),
        [Val::I32(ptr), Val::I32(len)] => {
            if *ptr < 0 || *len < 0 {
                return Err("Negative result pointer or length".to_string());
            }
            let memory = instance
                .get_memory(&mut *store, "memory")
                .ok_or_else(|| "Missing exported memory".to_string())?;
            let data = memory.data(&*store);
            let ptr = *ptr as usize;
            let len = *len as usize;
            if len > MAX_WASM_OUTPUT_BYTES {
                return Err(format!("Result output exceeds max {} bytes", MAX_WASM_OUTPUT_BYTES));
            }
            if ptr.checked_add(len).map_or(true, |end| end > data.len()) {
                return Err("Result pointer out of bounds".to_string());
            }
            Ok(data[ptr..ptr + len].to_vec())
        }
        _ => Err("Unsupported entrypoint return type".to_string()),
    }
}

struct KzgParams {
    max_degree: usize,
    params: UniversalParams<Bls12_381>,
}

static KZG_PARAMS: OnceLock<Mutex<Option<KzgParams>>> = OnceLock::new();

fn kzg_commitment(data: &[u8]) -> Result<Vec<u8>, String> {
    let polynomial = data_to_polynomial(data);
    let degree = polynomial.degree();
    let supported_degree = degree.max(1);

    let params = get_kzg_params(supported_degree)?;
    let powers = kzg_powers(&params, supported_degree)?;

    let (commitment, _) = KZG10::<Bls12_381, DensePolynomial<Fr>>::commit(
        &powers,
        &polynomial,
        None,
        None,
    )
    .map_err(|err| format!("kzg commit failed: {err}"))?;

    let mut bytes = Vec::new();
    commitment
        .0
        .serialize_compressed(&mut bytes)
        .map_err(|err| format!("kzg serialize failed: {err}"))?;
    Ok(bytes)
}

fn get_kzg_params(required_degree: usize) -> Result<UniversalParams<Bls12_381>, String> {
    let cache = KZG_PARAMS.get_or_init(|| Mutex::new(None));
    let mut guard = cache
        .lock()
        .map_err(|_| "kzg params lock poisoned".to_string())?;

    let needs_refresh = match guard.as_ref() {
        Some(existing) => existing.max_degree < required_degree,
        None => true,
    };

    if needs_refresh {
        let mut rng = StdRng::from_seed([42u8; 32]);
        let params = KZG10::<Bls12_381, DensePolynomial<Fr>>::setup(
            required_degree,
            false,
            &mut rng,
        )
        .map_err(|err| format!("kzg setup failed: {err}"))?;
        *guard = Some(KzgParams {
            max_degree: required_degree,
            params,
        });
    }

    Ok(guard
        .as_ref()
        .expect("kzg params missing after setup")
        .params
        .clone())
}

fn kzg_powers(
    params: &UniversalParams<Bls12_381>,
    supported_degree: usize,
) -> Result<Powers<'_, Bls12_381>, String> {
    if supported_degree >= params.powers_of_g.len() {
        return Err("kzg params too small for degree".to_string());
    }

    let powers_of_g = params.powers_of_g[..=supported_degree].to_vec();
    let powers_of_gamma_g = (0..=supported_degree)
        .map(|i| params.powers_of_gamma_g[&i])
        .collect();

    Ok(Powers {
        powers_of_g: Cow::Owned(powers_of_g),
        powers_of_gamma_g: Cow::Owned(powers_of_gamma_g),
    })
}

fn data_to_polynomial(data: &[u8]) -> DensePolynomial<Fr> {
    if data.is_empty() {
        return DensePolynomial::from_coefficients_vec(vec![Fr::from(0u64), Fr::from(0u64)]);
    }

    const CHUNK_SIZE: usize = 32;
    let mut coeffs = Vec::with_capacity((data.len() + CHUNK_SIZE - 1) / CHUNK_SIZE);

    for chunk in data.chunks(CHUNK_SIZE) {
        let coeff = Fr::from_le_bytes_mod_order(chunk);
        coeffs.push(coeff);
    }

    if coeffs.len() < 2 {
        coeffs.push(Fr::from(0u64));
    }

    DensePolynomial::from_coefficients_vec(coeffs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wasm_vm() {
        let mut vm = WasmVM::new(1_000_000);
        let contract_id = vm.deploy_contract(vec![0x00, 0x61, 0x73, 0x6d]);
        assert_eq!(vm.get_contract_count(), 1);

        let result = vm.execute(&contract_id, "test", vec![]);
        assert!(result.is_err());
    }

    #[test]
    fn sandbox_enforces_bytecode_limit_and_fuel_metering() {
        let mut vm = WasmVM::new(1_000);
        // Infinite loop module: (module (func (export "run") (loop br 0)))
        let inf_loop_wasm = vec![
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
            0x03, 0x02, 0x01, 0x00,
            0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00,
            0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
        ];
        let cid = vm.deploy_contract(inf_loop_wasm);
        let err = vm.execute(&cid, "run", vec![]).unwrap_err();
        assert!(err.contains("wasm call error"), "expected fuel trap, got: {}", err);

        // Oversized bytecode rejected cleanly.
        let oversized = vec![0x00u8; MAX_WASM_BYTECODE_BYTES + 1];
        let size_err = WasmVM::execute_code_with_fuel(&vm.engine, "oversized", &oversized, "run", vec![], 1_000).unwrap_err();
        assert!(size_err.contains("exceeds maximum size"));
    }
}
