const { ethers } = require('ethers');
const { spawnSync } = require('child_process');
const path = require('path');

console.log('╔═══════════════════════════════════════════════════════════╗');
console.log('║       🔑 NUSA CHAIN - BUAT WALLET BARU 🔑                 ║');
console.log('╚═══════════════════════════════════════════════════════════╝');
console. log('');

const walletMode = (process.env.NUSA_WALLET_MODE || 'legacy').toLowerCase();

if (walletMode === 'quantum' || walletMode === 'pq') {
    const walletDir = path.resolve(__dirname, '..', 'wallet-app');
    const env = {
        ...process.env,
        NUSA_PQ_LIB: process.env.NUSA_PQ_LIB || '',
    };
    const result = spawnSync('dart', ['run', 'wallet.dart'], {
        cwd: walletDir,
        stdio: 'inherit',
        env,
    });
    if (result.error) {
        console.log('');
        console.log('❌ Dart wallet tidak bisa dijalankan.');
        console.log('➡️  Jalankan manual dari wallet-app:');
        console.log('   NUSA_PQ_LIB=/path/to/libnusa_pq.so dart run wallet.dart');
    }
    return;
}

// Bikin wallet random (legacy, secp256k1)
const wallet = ethers.Wallet.createRandom();

console.log('✅ WALLET BARU BERHASIL DIBUAT! ');
console.log('');
console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
console.log('📍 ADDRESS (Public):');
console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
console.log(wallet.address);
console.log('');

console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
console.log('🔐 PRIVATE KEY (RAHASIA!  ):');
console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
console. log(wallet.privateKey);
console.log('');

console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
console.log('📝 MNEMONIC (Backup Phrase):');
console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
console.log(wallet.mnemonic. phrase);
console.log('');

console.log('⚠️  PENTING - BACA INI!  ');
console.log('');
console.log('1.  SIMPAN private key & mnemonic di tempat AMAN!  ');
console.log('2.  JANGAN share ke siapapun! ');
console.log('3.  JANGAN commit ke Git!');
console.log('4. Siapa yang punya private key = punya akses penuh! ');
console.log('');

console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
console.log('📋 COPY INI KE FILE .env:');
console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
console. log(`PRIVATE_KEY=${wallet.privateKey}`);
console. log(`WALLET_ADDRESS=${wallet.address}`);
console.log('');
