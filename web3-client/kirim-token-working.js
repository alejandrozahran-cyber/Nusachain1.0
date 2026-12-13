const NusaWeb3 = require('./nusa-web3');
require('dotenv').config();

async function kirimToken() {
    console.log('╔═══════════════════════════════════════════════════════════╗');
    console. log('║       💸 NUSA CHAIN - KIRIM TOKEN 💸                      ║');
    console.log('╚═══════════════════════════════════════════════════════════╝');
    console. log('');

    const rpcMode = (process.env.NUSA_RPC_MODE || 'nusa').toLowerCase();
    if (rpcMode === 'nusa') {
        await kirimNusa();
        return;
    }

    const web3 = new NusaWeb3();
    
    try {
        const from = '0x8e2A55147E81b8A8744Ed8b2301a245C2cA76Fe6';
        const to = '0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb';
        const amount = 0.1;
        
        console. log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('📋 DETAIL TRANSAKSI');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('From:', from);
        console.log('To:  ', to);
        console. log('Amount:', amount, 'NUSA');
        console. log('');
        
        // Cek balance sebelum
        console.log('Mengecek balance.. .');
        const balFromBefore = await web3.getBalance(from);
        const balToBefore = await web3. getBalance(to);
        
        console.log('Pengirim sebelum:', web3.fromWei(balFromBefore, 'ether'), 'NUSA');
        console.log('Penerima sebelum:', web3.fromWei(balToBefore, 'ether'), 'NUSA');
        console.log('');
        
        if (balFromBefore === 0n) {
            console.log('❌ Balance tidak cukup! ');
            return;
        }
        
        // Prepare transaction
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('⚡ PERSIAPAN TRANSAKSI');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        
        const valueWei = web3.toWei(amount, 'ether');
        const valueHex = '0x' + valueWei.toString(16);
        
        console.log('Value (wei):', valueWei.toString());
        console.log('Value (hex):', valueHex);
        console.log('');
        
        // Estimate gas
        console.log('Estimating gas...');
        const gasEstimate = await web3.estimateGas({
            from: from,
            to: to,
            value: valueHex
        });
        
        const gasPrice = await web3.getGasPrice();
        
        console.log('Gas limit:', gasEstimate);
        console.log('Gas price:', web3.fromWei(gasPrice, 'gwei'), 'Gwei');
        console.log('Gas cost:', web3.fromWei(BigInt(gasEstimate) * gasPrice, 'ether'), 'NUSA');
        console.log('');
        
        // Build & send transaction
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('🚀 MENGIRIM TRANSAKSI');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        
        const tx = {
            from: from,
            to: to,
            value: valueHex,
            gas: '0x' + gasEstimate. toString(16),
            gasPrice: '0x' + gasPrice.toString(16)
        };
        
        console.log('Transaction:');
        console.log(JSON.stringify(tx, null, 2));
        console.log('');
        
        console.log('Sending via eth_sendTransaction...');
        const txHash = await web3.sendTransaction(tx);
        
        console.log('');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('✅ TRANSAKSI TERKIRIM! ');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('TX Hash:', txHash);
        console.log('');
        
        // Wait for processing
        console.log('Menunggu 5 detik untuk processing...');
        for (let i = 5; i > 0; i--) {
            process.stdout.write(`${i}... `);
            await new Promise(r => setTimeout(r, 1000));
        }
        console.log('');
        console.log('');
        
        // Check balance after
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('💰 BALANCE SETELAH TRANSAKSI');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        
        const balFromAfter = await web3.getBalance(from);
        const balToAfter = await web3. getBalance(to);
        
        console.log('Pengirim setelah:', web3. fromWei(balFromAfter, 'ether'), 'NUSA');
        console. log('Penerima setelah:', web3.fromWei(balToAfter, 'ether'), 'NUSA');
        console.log('');
        
        // Calculate changes
        const sentAmount = balFromBefore - balFromAfter;
        const receivedAmount = balToAfter - balToBefore;
        
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('📊 PERUBAHAN');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        
        if (sentAmount > 0n) {
            console.log('Pengirim: -' + web3.fromWei(sentAmount, 'ether'), 'NUSA (termasuk gas)');
            console.log('Penerima: +' + web3.fromWei(receivedAmount, 'ether'), 'NUSA');
            console.log('');
            console.log('🎉 TRANSFER BERHASIL!');
        } else {
            console.log('⚠️  Balance belum berubah');
            console.log('   Kemungkinan:');
            console.log('   1. Transaksi belum di-process');
            console.log('   2. Server belum implement transaction processing');
            console.log('   3. Transaksi gagal validasi');
            console.log('');
            console.log('TX Hash masih valid:', txHash);
        }
        
    } catch (error) {
        console.error('');
        console.error('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.error('❌ ERROR');
        console.error('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.error('Message:', error.message);
        console.error('');
        
        console.error('Debug:');
        console.error('  Blockchain running? ', await checkBlockchain());
        console.error('');
        console.error('💡 Next steps:');
        console.error('  - docker logs nusa-node --tail 30');
        console.error('  - Check if eth_sendTransaction is implemented');
    }
}

async function kirimNusa() {
    const web3 = new NusaWeb3();

    const from = process.env.NUSA_FROM || '';
    const to = process.env.NUSA_TO || '';
    const amount = process.env.NUSA_AMOUNT || '100';
    const rawTx = process.env.NUSA_RAW_TX || '';

    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
    console.log('📋 DETAIL TRANSAKSI (NUSA)');
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
    console.log('From:', from || '(set NUSA_FROM)');
    console.log('To:  ', to || '(set NUSA_TO)');
    console.log('Amount:', amount, 'NUSA');
    console.log('');

    if (!from || !to) {
        console.log('❌ NUSA_FROM/NUSA_TO belum di-set.');
        console.log('Contoh:');
        console.log('  NUSA_FROM=nusa1... NUSA_TO=nusa1... node web3-client/kirim-token-working.js');
        return;
    }

    console.log('Mengecek balance & sequence.. .');
    const balFromBefore = await web3.nusaGetBalance(from);
    const seqFrom = await web3.nusaGetSequence(from);

    if (balFromBefore === null || seqFrom === null) {
        console.log('❌ Address tidak ditemukan di chain.');
        return;
    }

    console.log('Pengirim balance:', balFromBefore.toString(), 'NUSA');
    console.log('Pengirim sequence:', seqFrom.toString());
    console.log('');

    if (!rawTx) {
        console.log('⚠️  NUSA_RAW_TX belum disediakan.');
        console.log('Gunakan wallet Dart untuk membuat raw tx quantum-safe, lalu set env:');
        console.log('  export NUSA_RAW_TX=0x...');
        console.log('  node web3-client/kirim-token-working.js');
        return;
    }

    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
    console.log('🚀 MENGIRIM TRANSAKSI (nusa_sendRawTx)');
    console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
    const txHash = await web3.nusaSendRawTx(rawTx);
    console.log('✅ TRANSAKSI TERKIRIM!');
    console.log('TX Hash:', txHash);
}

async function checkBlockchain() {
    try {
        const web3 = new NusaWeb3();
        await web3.getBlockNumber();
        return '✅ Yes';
    } catch {
        return '❌ No';
    }
}

kirimToken();
