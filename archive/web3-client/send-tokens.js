const { Web3 } = require('web3');
require('dotenv').config();

const web3 = new Web3(process.env.RPC_URL || 'http://localhost:8545');

async function sendTokens() {
    console.log('╔═══════════════════════════════════════════════════════════╗');
    console.log('║       💸 NUSA CHAIN - SEND TOKENS 💸                      ║');
    console. log('╚═══════════════════════════════════════════════════════════╝');
    console.log('');

    try {
        const accounts = await web3.eth.getAccounts();
        
        if (accounts.length === 0) {
            console.log('❌ No accounts available');
            return;
        }

        const from = accounts[0];
        const to = '0x1234567890AbCdEf1234567890AbCdEf12345678';
        const amount = '0.1';

        console.log('Transaction Details:');
        console.log(`  From:   ${from}`);
        console.log(`  To:     ${to}`);
        console.log(`  Amount: ${amount} NUSA`);
        console. log('');

        // Check balance
        const balance = await web3. eth.getBalance(from);
        const balanceEth = web3.utils.fromWei(balance, 'ether');
        console.log(`Sender Balance: ${balanceEth} NUSA`);
        console.log('');

        // Estimate gas
        console.log('Estimating gas...');
        const gasEstimate = await web3.eth.estimateGas({
            from: from,
            to: to,
            value: web3.utils.toWei(amount, 'ether')
        });
        console.log(`  Gas Estimate: ${gasEstimate}`);
        console.log('');

        // Get gas price
        const gasPrice = await web3.eth.getGasPrice();
        console.log(`  Gas Price: ${web3.utils.fromWei(gasPrice, 'gwei')} Gwei`);
        console.log('');

        // Send transaction
        console.log('Sending transaction...');
        const tx = await web3.eth.sendTransaction({
            from: from,
            to: to,
            value: web3.utils.toWei(amount, 'ether'),
            gas: gasEstimate,
            gasPrice: gasPrice
        });

        console.log('');
        console.log('✅ Transaction sent successfully!');
        console.log(`  Transaction Hash: ${tx.transactionHash}`);
        console.log(`  Block Number: ${tx.blockNumber}`);
        console.log(`  Gas Used: ${tx.gasUsed}`);
        console. log('');

    } catch (error) {
        console.error('❌ Transaction failed:', error.message);
    }
}

sendTokens();
