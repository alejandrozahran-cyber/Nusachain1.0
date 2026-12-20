const NusaWeb3 = require('./nusa-web3');
const { ethers } = require('ethers');
require('dotenv').config();

async function kirimToken() {
    console.log('╔═══════════════════════════════════════════════════════════╗');
    console.log('║       💸 NUSA CHAIN - KIRIM TOKEN 💸                      ║');
    console.log('╚═══════════════════════════════════════════════════════════╝');
    console.log('');
    
    const web3 = new NusaWeb3();
    
    try {
        // Setup wallet
        const privateKey = process.env.PRIVATE_KEY;
        const from = process.env. WALLET_ADDRESS || '0x8e2A55147E81b8A8744Ed8b2301a245C2cA76Fe6';
        const to = '0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb'; // Genesis account
        const amount = 0.1; // 0.1 NUSA
        
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('📋 DETAIL TRANSAKSI');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('From:', from);
        console.log('To:  ', to);
        console. log('Amount:', amount, 'NUSA');
        console.log('');
        
        // Cek balance pengirim
        console.log('Mengecek balance pengirim...');
        const balanceBefore = await web3.getBalance(from);
        console.log('Balance sebelum:', web3.fromWei(balanceBefore, 'ether'), 'NUSA');
        
        if (balanceBefore === 0n) {
            console.log('❌ Balance tidak cukup! ');
            return;
        }
        console.log('');
        
        // Cek balance penerima
        console.log('Balance penerima sebelum:', web3.fromWei(await web3.getBalance(to), 'ether'), 'NUSA');
        console.log('');
        
        // Estimate gas
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('⚡ ESTIMASI GAS');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        
        const valueWei = web3.toWei(amount, 'ether');
        const valueHex = '0x' + valueWei. toString(16);
        
        const gasEstimate = await web3.estimateGas({
            from: from,
            to: to,
            value: valueHex
        });
        
        const gasPrice = await web3.getGasPrice();
        const gasCost = BigInt(gasEstimate) * gasPrice;
        
        console. log('Gas Limit:', gasEstimate);
        console.log('Gas Price:', web3.fromWei(gasPrice, 'gwei'), 'Gwei');
        console.log('Total Gas Cost:', web3.fromWei(gasCost, 'ether'), 'NUSA');
        console.log('');
        
        // Build transaction
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console. log('📝 MEMBANGUN TRANSAKSI');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        
        const tx = {
            from: from,
            to: to,
            value: valueHex,
            gas: '0x' + gasEstimate. toString(16),
            gasPrice: '0x' + gasPrice.toString(16)
        };
        
        console.log('Transaction object:');
        console.log(JSON.stringify(tx, null, 2));
        console.log('');
        
        // Sign transaction dengan ethers
        console.log('🔐 Menandatangani transaksi dengan private key...');
        
        const provider = new ethers.JsonRpcProvider(process.env.RPC_URL || 'http://localhost:8545');
        const wallet = new ethers.Wallet(privateKey, provider);
        
        // Get nonce
        const nonce = await provider.getTransactionCount(from, 'latest');
        console. log('Nonce:', nonce);
        console.log('');
        
        // Kirim transaksi
        console. log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('🚀 MENGIRIM TRANSAKSI');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        
        const txResponse = await wallet.sendTransaction({
            to: to,
            value: ethers.parseEther(amount. toString()),
            gasLimit: gasEstimate,
            gasPrice: gasPrice
        });
        
        console. log('✅ Transaksi terkirim! ');
        console.log('TX Hash:', txResponse.hash);
        console.log('');
        
        // Wait for confirmation
        console.log('Menunggu konfirmasi...');
        const receipt = await txResponse.wait();
        
        console.log('');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('✅ TRANSAKSI BERHASIL DIKONFIRMASI!');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('Block Number:', receipt.blockNumber);
        console.log('Gas Used:', receipt.gasUsed. toString());
        console.log('Status:', receipt.status === 1 ? 'Success ✅' : 'Failed ❌');
        console.log('');
        
        // Cek balance setelah transaksi
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('💰 BALANCE SETELAH TRANSAKSI');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        
        const balanceAfterFrom = await web3.getBalance(from);
        const balanceAfterTo = await web3.getBalance(to);
        
        console.log('Pengirim:', web3.fromWei(balanceAfterFrom, 'ether'), 'NUSA');
        console.log('Penerima:', web3.fromWei(balanceAfterTo, 'ether'), 'NUSA');
        console.log('');
        
        console.log('Perubahan:');
        console.log('  Pengirim: -' + web3.fromWei(balanceBefore - balanceAfterFrom, 'ether'), 'NUSA');
        console.log('  Penerima: +' + amount, 'NUSA');
        console.log('');
        
        console.log('🎉 TRANSFER TOKEN BERHASIL!');
        
    } catch (error) {
        console.error('');
        console.error('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.error('❌ TRANSAKSI GAGAL');
        console.error('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.error('Error:', error.message);
        
        if (error.code) {
            console.error('Error Code:', error.code);
        }
        
        // Debugging info
        if (error.code === 'SERVER_ERROR') {
            console.error('');
            console.error('💡 Tips:');
            console.error('  - Pastikan blockchain running (docker ps)');
            console.error('  - Cek RPC endpoint bisa diakses (curl localhost:8545)');
            console.error('  - Lihat logs: docker logs nusa-node');
        }
    }
}

kirimToken();
