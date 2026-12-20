const NusaWeb3 = require('./nusa-web3');
require('dotenv').config();

async function cekSemuaAccounts() {
    console.log('╔═══════════════════════════════════════════════════════════╗');
    console.log('║       💰 CEK SEMUA ACCOUNTS 💰                            ║');
    console.log('╚═══════════════════════════════════════════════════════════╝');
    console.log('');
    
    const web3 = new NusaWeb3();
    
    try {
        // 1. Genesis account
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('1.  GENESIS ACCOUNT');
        console. log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        const genesis = '0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb';
        const genBalance = await web3.getBalance(genesis);
        console.log('Address:', genesis);
        console.log('Balance:', web3.fromWei(genBalance, 'ether'), 'NUSA');
        console.log('Wei:', genBalance.toString());
        console.log('');
        
        // 2. Wallet baru kamu
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('2.  WALLET BARU KAMU');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        const wallet = process.env.WALLET_ADDRESS;
        const walletBalance = await web3.getBalance(wallet);
        console.log('Address:', wallet);
        console.log('Balance:', web3.fromWei(walletBalance, 'ether'), 'NUSA');
        console.log('Wei:', walletBalance.toString());
        console.log('');
        
        // 3. Accounts dari RPC
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('3. ACCOUNTS DARI RPC');
        console. log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        const accounts = await web3.getAccounts();
        console.log('Total accounts:', accounts.length);
        for (let i = 0; i < accounts.length; i++) {
            const bal = await web3.getBalance(accounts[i]);
            console. log(`${i + 1}. ${accounts[i]}: ${web3. fromWei(bal, 'ether')} NUSA`);
        }
        console.log('');
        
        // Summary
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('📊 SUMMARY');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        const totalSupply = genBalance + walletBalance;
        console. log('Total Supply:', web3.fromWei(totalSupply, 'ether'), 'NUSA');
        console.log('');
        
        if (walletBalance === 0n) {
            console.log('⚠️  Wallet baru belum punya balance');
            console.log('   Perlu ditambah ke genesis & rebuild blockchain');
        }
        
    } catch (error) {
        console.error('❌ Error:', error.message);
    }
}

cekSemuaAccounts();
