const { Web3 } = require('web3');
require('dotenv').config();

const web3 = new Web3(process.env.RPC_URL || 'http://localhost:8545');

async function checkBalance() {
    console.log('╔═══════════════════════════════════════════════════════════╗');
    console.log('║       💰 NUSA CHAIN - BALANCE CHECK 💰                    ║');
    console.log('╚═══════════════════════════════════════════════════════════╝');
    console.log('');

    try {
        const accounts = await web3.eth.getAccounts();
        
        if (accounts.length === 0) {
            console. log('⚠️  No accounts found');
            return;
        }

        console.log(`Found ${accounts.length} account(s):\n`);

        for (let i = 0; i < accounts.length; i++) {
            const address = accounts[i];
            const balance = await web3.eth. getBalance(address);
            const balanceEth = web3.utils.fromWei(balance, 'ether');
            
            console.log(`Account ${i + 1}:`);
            console.log(`  Address: ${address}`);
            console.log(`  Balance: ${balanceEth} NUSA`);
            console.log(`  Wei:     ${balance}`);
            console.log('');
        }

        console. log('✅ Balance check complete! ');

    } catch (error) {
        console.error('❌ Error:', error.message);
    }
}

checkBalance();
