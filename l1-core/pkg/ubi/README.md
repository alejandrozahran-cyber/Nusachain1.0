# NUSA Chain - UBI System Implementation

## Files

- **ubi.go** - Core UBI system, human registration, daily claiming
- **worldid.go** - WorldID, Gitcoin Passport, BrightID, Proof of Humanity integrations
- **distribution.go** - Distribution engine, pool management, fraud detection
- **rpc.go** - HTTP RPC endpoints for registration, claiming, queries
- **ubi_test.go** - Unit tests for UBI system

## Quick Start

```go
// Initialize UBI system
ubiSystem := ubi.NewUBISystem()
distEngine := ubi.NewDistributionEngine(ubiSystem)
rpcServer := ubi.NewUBIRPCServer(ubiSystem, distEngine, 9090)

// Start distribution engine
distEngine.Start()

// Start RPC server
go rpcServer.Start()

// Register human
profile, err := ubiSystem.RegisterHuman(
    address,
    publicKey,
    biometricData,
    verificationProofs,
)

// Claim daily UBI
amount, txHash, err := distEngine.ProcessClaim(humanID, address)
```

## Testing

```bash
cd /home/zahran/Dokumen/zahran-2-chain/l1-core/pkg/ubi
go test -v
go test -bench=.
```

## Integration

See [docs/UBI.md](/docs/UBI.md) for full documentation.
