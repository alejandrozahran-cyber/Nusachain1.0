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
use wasmtime::{Engine, Func, Instance, Module, Store, Val};

pub struct WasmVM {
    engine: Engine,
    instances: HashMap<String, Vec<u8>>,
    commitments: HashMap<String, Vec<u8>>,
    #[allow(dead_code)]
    gas_limit: u64,
}

impl WasmVM {
    pub fn new(gas_limit: u64) -> Self {
        WasmVM {
            engine: Engine::default(),
            instances: HashMap::new(),
            commitments: HashMap::new(),
            gas_limit,
        }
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

    pub fn execute(&self, contract_id: &str, method: &str, _params: Vec<u8>) -> Result<Vec<u8>, String> {
        if !self.instances.contains_key(contract_id) {
            return Err("Contract not found".to_string());
        }

        println!("⚡ Executing WASM: {}::{}", contract_id, method);

        let code = self
            .instances
            .get(contract_id)
            .ok_or_else(|| "Contract not found".to_string())?;

        let module = Module::from_binary(&self.engine, code)
            .map_err(|err| format!("wasm module error: {err}"))?;
        let mut store = Store::new(&self.engine, ());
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

    pub fn get_contract_count(&self) -> usize {
        self.instances.len()
    }

    pub fn get_contract_commitment(&self, contract_id: &str) -> Option<&[u8]> {
        self.commitments.get(contract_id).map(|bytes| bytes.as_slice())
    }
}

fn execute_entry(
    store: &mut Store<()>,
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
            let memory = instance
                .get_memory(&mut *store, "memory")
                .ok_or_else(|| "Missing exported memory".to_string())?;
            let data = memory.data(&*store);
            let ptr = *ptr as usize;
            let len = *len as usize;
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
}
