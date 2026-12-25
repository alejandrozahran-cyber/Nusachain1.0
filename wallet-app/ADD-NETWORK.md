# Add ZaraX to a wallet (EIP-3085) — local package, NOT live

> **⛔ Do not use yet.** No public RPC or block-explorer URL has been published, and the
> testnet is **OFF by owner order**. Do not add this network or send funds until the owner
> publishes the official RPC URL through an official channel. An RPC URL from anyone else
> could be a fake endpoint that lies about balances.

`add-network.html` (same folder) is a self-contained local page — no external network
calls, no CDN, no fonts — that sends one `wallet_addEthereumChain`
([EIP-3085](https://eips.ethereum.org/EIPS/eip-3085)) request to MetaMask, Trust Wallet,
Rabby, or OKX Wallet. Open it locally (or inside a wallet app's built-in browser on
mobile), pick mainnet/testnet, paste the owner-published RPC URL into the configurable
field, and approve the wallet's own confirmation screen. The page never asks for a seed
phrase/private key and never sends a transaction.

## Network parameters

| Field | Mainnet | Testnet |
|---|---|---|
| `chainName` | `ZaraX` | `ZaraX Testnet` |
| Chain ID (decimal) | `1313376900` | `1313376901` |
| `chainId` (hex, EIP-3085) | `0x4e488a84` | `0x4e488a85` |
| `nativeCurrency` | `{ name: "ZRAX", symbol: "ZRAX", decimals: 18 }` | same |
| `rpcUrls` | **placeholder — to be published by owner** | **placeholder — to be published by owner** |
| `blockExplorerUrls` | **placeholder — optional, to be published by owner** | **placeholder — optional, to be published by owner** |

Hex verified by computation (`python3 -c "print(hex(1313376900), hex(1313376901))"` →
`0x4e488a84 0x4e488a85`). Note: `0x4e555341` ("ZRAX" as ASCII) is **not** the chain ID —
do not use it.

Example request (URLs are placeholders until the owner publishes real ones):

```json
{
  "method": "wallet_addEthereumChain",
  "params": [{
    "chainId": "0x4e488a84",
    "chainName": "ZaraX",
    "nativeCurrency": { "name": "ZRAX", "symbol": "ZRAX", "decimals": 18 },
    "rpcUrls": ["https://RPC-URL-TO-BE-PUBLISHED-BY-OWNER.example"],
    "blockExplorerUrls": ["https://EXPLORER-URL-TO-BE-PUBLISHED-BY-OWNER.example"]
  }]
}
```

## Limitations — read before sending anything

- **Transfers plus EVM.** The Ethereum-compatible interface supports sending/receiving
  the native coin (ZRAX) from standard wallets, and contract deployment/calls via
  locally signed raw transactions (`eth_sendRawTransaction`). There is no
  `eth_sendTransaction` and no unlocked accounts. Verify any contract address
  yourself before interacting; no public RPC/explorer is published yet.
- **Fixed wallet fee: 1000 native base units** per transfer. The wallet's displayed gas
  estimate may differ slightly from the fee actually charged; the charged fee is the
  fixed 1000 base units.
- **Units:** 1 ZRAX = 10^12 native base units. Wallets display 18 decimals, so each
  native base unit is scaled ×1,000,000 into the wei-style representation the wallet
  shows (1 base unit = 1,000,000 wei; the 1000-base-unit fee = 0.000000001 ZRAX =
  1,000,000,000 wei).

## Trust Wallet: add manually (fallback)

If the automatic add fails in Trust Wallet (menu labels vary by version):

1. Open Trust Wallet → **Settings → Networks** (some versions: tap the network selector
   at the top of the home screen, then **+ / Add custom network**).
2. Tap **Add custom network**, choose the **Ethereum / EVM** network type.
3. Fill in: Network name `ZaraX` (or `ZaraX Testnet`), Chain ID `1313376900`
   (or `1313376901`; hex `0x4e488a84` / `0x4e488a85` if the form asks for hex),
   Symbol `ZRAX`, Decimals `18`, RPC URL = owner-published URL (none exists yet —
   wait for it), Block explorer URL = owner-published URL or blank.
4. Save, then select the new network to view your ZRAX balance.

The same manual values work in MetaMask (Settings → Networks → Add network manually),
Rabby (More → Add Custom Network), and OKX Wallet (network selector → Custom network).
