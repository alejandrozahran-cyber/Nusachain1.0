const { ethers } = require('ethers');
require('dotenv').config();

async function testWallet() {
    console.log('╔═══════════════════════════════════════════════════════════╗');
    console.log('║       🧪 TEST WALLET BARU 🧪                              ║');
    console.log('╚═══════════════════════════════════════════════════════════╝');
    console.log('');
    
    try {
        // Connect ke NUSA Chain
        const provider = new ethers.JsonRpcProvider(process.env.RPC_URL);
        
        // Load wallet dari private key
        const wallet = new ethers.Wallet(process.env.PRIVATE_KEY, provider);
        
        console.log('✅ Wallet loaded! ');
        console.log('');
        console.log('Address:', wallet.address);
        console.log('');
        
        // Cek balance
        console.log('Mengecek balance...');
        const balance = await provider.getBalance(wallet.address);
        console.log('Balance:', ethers.formatEther(balance), 'NUSA');
        console.log('');
        
        // Cek chain info
        const chainId = await provider.getNetwork();
        console.log('Connected to Chain ID:', chainId.chainId. toString());
        console.log('');
        
        // Cek block number
        const blockNumber = await provider.  getBlockNumber();
        console. log('Current Block:', blockNumber);
        console.log('');
        
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('✅ WALLET SIAP DIGUNAKAN! ');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('');
        console.log('💡 Wallet ini balance-nya 0 NUSA');
        console.log('   Untuk dapat token, bisa:');
        console.log('   1. Deploy faucet contract');
        console. log('   2. Add balance di genesis (edit Rust)');
        console.log('   3. Receive dari wallet lain');
        
    } catch (error) {
        console.error('❌ Error:', error.message);
    }
}

testWallet();
