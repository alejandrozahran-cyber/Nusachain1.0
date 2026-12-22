> **SUPERSEDED (20 Dec 2026, strengthened):** The claims below do not reflect the current code and must not be quoted as current state (this includes production-ready/mainnet, 50K TPS, TurboBFT, EVM/Move/Multi-VM, IPFS/IBC, and test pass-rate claims). Current honest state: see `README.md` and the project roadmap (`ROADMAP-IMPLEMENTASI-20DES.md`); CHANGES-*.md phase records win on engineering history. Note: a shielded pool now exists but is gated OFF by default (`NUSA_ENABLE_EXPERIMENTAL_ZK=true`); legacy `/privacy/*` endpoints were removed (batch 6; they 404), and `/zkvm/compress` is batch proof compression (2-5 v1 executions into one aggregate STARK, verified via `/zkvm/compress/verify`), not block compression. The zkVM is a custom Winterfell STARK VM, not RISC-V/EVM. Kept for history only.

# Zarax API Documentation

## L1 Node API (Port 8080)

### Get Chain Info

---

## L2 RPC REST API (Port 8545)

### Cross-Chain Bridge

**Base URL:** `http://localhost:8545`

#### POST /bridge/fee/estimate
Estimate bridge fee.

Request:
```json
{
  "amount": "100000",
  "from_chain": "Ethereum",
  "to_chain": "ZRAX"
}
```

Response:
```json
{
  "from_chain": "Ethereum",
  "to_chain": "ZRAX",
  "amount": "100000",
  "base_fee": "3000",
  "percentage_fee": "100",
  "total_fee": "3100"
}
```

#### POST /bridge/lock
Lock assets on source chain.

Request:
```json
{
  "tx_id": "bridge_tx_001",
  "from_chain": "Ethereum",
  "from_address": "0xSourceWallet",
  "to_chain": "ZRAX",
  "to_address": "nusa1destination",
  "amount": "100000",
  "token": "USDT"
}
```

Response:
```json
{
  "success": true,
  "tx_id": "bridge_tx_001",
  "from_chain": "Ethereum",
  "to_chain": "ZRAX",
  "amount": "100000",
  "status": "Locked",
  "fee": "3100"
}
```

#### POST /bridge/mint
Mint wrapped tokens on destination chain.

Request:
```json
{
  "tx_id": "bridge_tx_001",
  "to_chain": "ZRAX",
  "to_address": "nusa1destination",
  "amount": "100000",
  "signatures": ["sig_validator_1", "sig_validator_2"]
}
```

Response:
```json
{
  "success": true,
  "tx_id": "bridge_tx_001",
  "wrapped_token_id": "wNUSA-bridge_tx_001",
  "amount": "100000",
  "to_address": "nusa1destination",
  "validators_count": 2
}
```

#### POST /bridge/burn
Burn wrapped tokens and unlock original assets.

Request:
```json
{
  "tx_id": "bridge_tx_001",
  "from_address": "nusa1destination",
  "to_address": "0xSourceWallet",
  "amount": "100000",
  "wrapped_token_id": "wNUSA-bridge_tx_001"
}
```

Response:
```json
{
  "success": true,
  "tx_id": "bridge_tx_001",
  "amount_unlocked": "100000",
  "to_address": "0xSourceWallet",
  "status": "Completed"
}
```

#### GET /bridge/transaction/{tx_id}
Get bridge transaction details.

Response:
```json
{
  "id": "bridge_tx_001",
  "from_chain": "Ethereum",
  "to_chain": "ZRAX",
  "from_address": "0xSourceWallet",
  "to_address": "nusa1destination",
  "amount": "100000",
  "token": "USDT",
  "status": "Minted",
  "timestamp": 1767665058,
  "fee": "3100",
  "validators": ["sig_validator_1", "sig_validator_2"]
}
```

#### GET /bridge/transactions
List all bridge transactions.

Response:
```json
[
  {
    "id": "bridge_tx_001",
    "from_chain": "Ethereum",
    "to_chain": "ZRAX",
    "from_address": "0xSourceWallet",
    "to_address": "nusa1destination",
    "amount": "100000",
    "token": "USDT",
    "status": "Minted",
    "timestamp": 1767665058,
    "fee": "3100",
    "validators": ["sig_validator_1", "sig_validator_2"]
  }
]
```

#### GET /bridge/stats
Get bridge statistics.

Response:
```json
{
  "total_transactions": 1,
  "total_volume": "100000",
  "active_bridges": 0,
  "supported_chains": [
    "Ethereum",
    "Bitcoin",
    "Solana",
    "Polygon",
    "BSC",
    "Avalanche",
    "ZRAX"
  ],
  "locked_assets": {},
  "validators_count": 3
}
```

### Privacy Contracts

**Base URL:** `http://localhost:8545`

#### POST /privacy/tx/create
Create a private transaction (commitment + proof).

Request:
```json
{
  "amount": "1000",
  "recipient": "nusa1private"
}
```

Response:
```json
{
  "success": true,
  "tx_id": "ptx_1",
  "commitment": "commit_1000_nusa1private",
  "nullifier": "null_commit_1000_nusa1private",
  "proof": {
    "proof_data_hex": "010203",
    "public_inputs": ["1000"]
  },
  "encrypted_amount": "00000000000003e8"
}
```

#### POST /privacy/tx/verify
Verify a private transaction and mark nullifier as used.

Request:
```json
{
  "tx_id": "ptx_1"
}
```

Response:
```json
{
  "success": true,
  "tx_id": "ptx_1",
  "valid": true
}
```

#### POST /privacy/contract/deploy
Deploy a private contract (encrypted bytecode).

Request:
```json
{
  "bytecode_hex": "deadbeef",
  "owner": "alice",
  "allowed_callers": ["alice"]
}
```

Response:
```json
{
  "success": true,
  "contract_address": "private_contract_1"
}
```

#### POST /privacy/contract/call
Call a private function with encrypted inputs.

Request:
```json
{
  "contract_address": "private_contract_1",
  "caller": "alice",
  "function_name": "do_secret",
  "encrypted_inputs": [
    {
      "ciphertext_hex": "00",
      "encryption_key_id": "private_contract_1"
    }
  ]
}
```

Response:
```json
{
  "success": true,
  "contract_address": "private_contract_1",
  "function_name": "do_secret",
  "encrypted_result": "726573756c745f6f665f646f5f736563726574",
  "proof_hash": "hash_do_secret"
}
```

#### POST /privacy/keys/viewing
Create a viewing key for selective disclosure.

Request:
```json
{
  "contract_address": "private_contract_1"
}
```

Response:
```json
{
  "success": true,
  "contract_address": "private_contract_1",
  "viewing_key_hex": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
}
```

#### POST /privacy/contract/state/write
Write encrypted state.

Request:
```json
{
  "contract_address": "private_contract_1",
  "state_key": "greeting",
  "value_hex": "68656c6c6f",
  "caller": "alice"
}
```

Response:
```json
{
  "success": true,
  "contract_address": "private_contract_1",
  "state_key": "greeting"
}
```

#### POST /privacy/contract/state/read
Read private state with viewing key.

Request:
```json
{
  "contract_address": "private_contract_1",
  "state_key": "greeting",
  "viewing_key_hex": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
}
```

Response:
```json
{
  "success": true,
  "contract_address": "private_contract_1",
  "state_key": "greeting",
  "value_hex": "68656c6c6f"
}
```

#### GET /privacy/stats
Get privacy module stats.

Response:
```json
{
  "total_private_txs": 1,
  "used_nullifiers": 1,
  "total_contracts": 1,
  "encrypted_state_entries": 1,
  "execution_proofs": 1,
  "managed_keys": 1,
  "viewing_keys": 1
}
```

### zkVM (Zero-Knowledge VM)

**Base URL:** `http://localhost:8545`

#### POST /zkvm/execute
Execute bytecode and generate a proof.

Request:
```json
{
  "bytecode_hex": "01ff",
  "inputs": ["5", "10"],
  "proof_type": "SNARK"
}
```

Response:
```json
{
  "success": true,
  "output": "15",
  "proof": {
    "proof_data_hex": "0000",
    "public_inputs": ["15"],
    "proof_size": 256,
    "generation_time_ms": 12
  },
  "proof_system": "SNARK"
}
```

#### POST /zkvm/verify
Verify a proof with public inputs.

Request:
```json
{
  "proof_data_hex": "0000",
  "public_inputs": ["15"],
  "proof_type": "SNARK"
}
```

Response:
```json
{
  "success": true,
  "valid": true,
  "verification_time_ms": 0.12,
  "proof_system": "SNARK"
}
```

#### POST /zkvm/compress
Compress a block using a proof.

Request:
```json
{
  "transactions_hex": ["deadbeef", "cafebabe"]
}
```

Response:
```json
{
  "success": true,
  "tx_count": 2,
  "original_size": 8,
  "compressed_size": 256,
  "reduction_percent": "-3100.00%",
  "state_root": "root_hash_123"
}
```

#### GET /zkvm/stats
Get zkVM stats.

Response:
```json
{
  "proof_system": "SNARK",
  "total_proofs_generated": 1,
  "verification_time_ms": 0.12,
  "execution_steps": 1,
  "state_entries": 0
}
```

### WASM VM

**Base URL:** `http://localhost:8545`

#### POST /wasm/deploy
Deploy a WASM contract (hex encoded).

Request:
```json
{
  "code": "0061736d0100000001040160000003020100070a01065f737461727400000a040102000b"
}
```

Response:
```json
{
  "success": true,
  "contract_id": "wasm_0",
  "commitment": "blake3_...",
  "message": "WASM contract deployed successfully"
}
```

#### POST /wasm/execute
Execute a WASM contract (state-changing).

Request:
```json
{
  "contract_id": "wasm_0",
  "method": "_start",
  "params": null
}
```

Response:
```json
{
  "success": true,
  "contract_id": "wasm_0",
  "method": "_start",
  "result": "ok",
  "result_hex": "6f6b"
}
```

#### POST /wasm/call
Call a WASM contract (read-only).

Request:
```json
{
  "contract_id": "wasm_0",
  "method": "_start",
  "params": null
}
```

Response:
```json
{
  "success": true,
  "contract_id": "wasm_0",
  "method": "_start",
  "result": "ok",
  "result_hex": "6f6b"
}
```

#### GET /wasm/contract/{contract_id}
Get contract info.

Response:
```json
{
  "success": true,
  "contract_id": "wasm_0",
  "commitment": "blake3_...",
  "exists": true
}
```

#### GET /wasm/contracts
List deployed contracts.

Response:
```json
{
  "success": true,
  "total_contracts": 1,
  "message": "1 WASM contracts deployed"
}
```

#### GET /wasm/stats
Get WASM VM stats.

Response:
```json
{
  "success": true,
  "total_contracts": 1,
  "vm_status": "operational",
  "features": {
    "bytecode_hash_commitment": "blake3",
    "kzg_commitments": false,
    "gas_metering": true,
    "sandboxing": true
  }
}
```

### Stablecoin (ZRAXD)

**Base URL:** `http://localhost:8545`

#### POST /stablecoin/mint
Mint ZRAXD by depositing ZRAX (150% collateralization).

Request:
```json
{
  "user": "alice",
  "nusa_amount": "15000",
  "nusa_price": 1.0
}
```

Response:
```json
{
  "success": true,
  "user": "alice",
  "nusa_deposited": "15000",
  "nusd_minted": "10000",
  "collateral_ratio": 1.5,
  "health": 150.0
}
```

#### POST /stablecoin/burn
Burn ZRAXD to redeem ZRAX collateral.

Request:
```json
{
  "user": "alice",
  "nusd_amount": "5000",
  "nusa_price": 1.0
}
```

Response:
```json
{
  "success": true,
  "user": "alice",
  "nusd_burned": "5000",
  "nusa_returned": "7500",
  "remaining_collateral": "7500"
}
```

#### POST /stablecoin/rebalance
Rebalance ZRAXD supply to maintain peg.

Request:
```json
{
  "market_price": 1.02,
  "nusa_price": 1.0
}
```

Response:
```json
{
  "success": true,
  "previous_price": 1.0,
  "current_price": 1.02,
  "action_taken": "Supply expansion",
  "supply_change": "+1000 ZRAXD"
}
```

#### GET /stablecoin/stats
Get system-wide stablecoin stats.

Response:
```json
{
  "total_supply": "100000",
  "target_price": 1.0,
  "current_price": 1.0,
  "collateral_ratio": 1.5,
  "nusa_reserves": "150000",
  "nusd_supply": "100000",
  "collateral_ratio_percent": "150.00%",
  "peg_deviation": "0.00%"
}
```

#### GET /stablecoin/position/{user}?nusa_price=1.0
Get user position and health.

Response:
```json
{
  "user": "alice",
  "nusa_deposited": "15000",
  "nusd_minted": "10000",
  "collateral_ratio": 150.0,
  "health_status": "safe"
}
```

#### GET /stablecoin/positions
List all positions.

Response:
```json
{
  "count": 2,
  "positions": [
    {
      "user": "alice",
      "nusa_deposited": "15000",
      "nusd_minted": "10000"
    }
  ]
}
```

#### POST /stablecoin/liquidate/{user}?nusa_price=1.0
Liquidate an undercollateralized position.

Response:
```json
{
  "success": true,
  "user": "alice",
  "debt_cleared": "10000",
  "collateral_seized": "15000",
  "liquidator_bonus": "750",
  "health_before": "95.00%"
}
```

#### POST /stablecoin/pause
Pause all operations.

Response:
```json
{
  "success": true,
  "message": "Stablecoin system PAUSED - All operations disabled"
}
```

#### POST /stablecoin/unpause
Resume operations.

Response:
```json
{
  "success": true,
  "message": "Stablecoin system RESUMED - Operations enabled"
}
```

---

## Running the RPC Server & Tests

### Start server (local)
```bash
cargo build --release
./target/release/nusa-node
```

### Start server (Docker)
```bash
docker compose up -d
```

### Test scripts
```bash
./test-bridge.sh
./test-stablecoin.sh
./test-privacy.sh
./test-zkvm.sh
./test-wasm.sh
```
