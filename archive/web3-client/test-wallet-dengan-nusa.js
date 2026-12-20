const NusaWeb3 = require('./nusa-web3');
require('dotenv').config();

async function testWallet() {
    console.log('╔═══════════════════════════════════════════════════════════╗');
    console.log('║       🧪 TEST WALLET BARU 🧪                              ║');
    console.log('╚═══════════════════════════════════════════════════════════╝');
    console.log('');
    
    const web3 = new NusaWeb3();
    
    try {
        const walletAddress = process.env.WALLET_ADDRESS;
        
        console.log('✅ Wallet loaded! ');
        console.log('');
        console.log('Address:', walletAddress);
        console. log('');
        
        // Cek balance
        console. log('Mengecek balance.. .');
        const balance = await web3.getBalance(walletAddress);
        console.log('Balance:', web3.fromWei(balance, 'ether'), 'NUSA');
        console.log('Wei:', balance. toString());
        console.log('');
        
        // Cek chain info
        console.log('Chain ID:', await web3.getChainId());
        console.log('Block Number:', await web3.getBlockNumber());
        console.log('');
        
        if (balance === 0n) {
            console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
            console.log('⚠️  WALLET BALANCE = 0 NUSA');
            console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
            console.log('');
            console.log('Untuk dapat balance, perlu:');
            console.log('1.  Tambah wallet ke genesis (edit Rust code)');
            console.log('2. Rebuild blockchain');
            console.log('');
            console.log('Atau coba cek balance genesis account:');
            
            const genesis = '0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb';
            const genBalance = await web3.getBalance(genesis);
            console.log('');
            console.log('Genesis Account:', genesis);
            console.log('Genesis Balance:', web3.fromWei(genBalance, 'ether'), 'NUSA');
        } else {
            console. log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
            console.log('✅ WALLET SIAP DIGUNAKAN!');
            console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        }
        
    } catch (error) {
        console.error('❌ Error:', error. message);
    }
}

testWallet();
