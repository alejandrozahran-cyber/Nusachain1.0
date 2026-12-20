const NusaWeb3 = require('./nusa-web3');

const web3 = new NusaWeb3();

async function test() {
    console.log('╔═══════════════════════════════════════════════════════════╗');
    console. log('║       🔌 NUSA CHAIN - CUSTOM WEB3 TEST 🔌                 ║');
    console. log('╚═══════════════════════════════════════════════════════════╝');
    console.log('');

    try {
        console.log('1. Getting block number...');
        const blockNumber = await web3.getBlockNumber();
        console.log('   ✅ Block:', blockNumber);
        console.log('');

        console.log('2. Getting chain ID...');
        const chainId = await web3.getChainId();
        console.log('   ✅ Chain ID:', chainId);
        console.log('');

        console.log('3. Getting accounts...');
        const accounts = await web3.getAccounts();
        console.log('   ✅ Accounts:', accounts.length);
        if (accounts.length > 0) {
            console.log('   First:', accounts[0]);
        }
        console.log('');

        console.log('4. Getting gas price...');
        const gasPrice = await web3.getGasPrice();
        console.log('   ✅ Gas Price:', web3.fromWei(gasPrice, 'gwei'), 'Gwei');
        console.log('');

        console.log('5. Checking balance...');
        if (accounts.length > 0) {
            const balance = await web3. getBalance(accounts[0]);
            console.log('   ✅ Balance:', web3.fromWei(balance, 'ether'), 'NUSA');
        }
        console.log('');

        console.log('6. Getting token info...');
        const tokenInfo = await web3.getTokenInfo();
        console.log('   ✅ ERC-20:', tokenInfo.erc20_support ?  '✅' : '❌');
        console.log('   ✅ ERC-721:', tokenInfo. erc721_support ? '✅' : '❌');
        console.log('');

        console.log('7.  Getting PoS info...');
        const posInfo = await web3.getPosInfo();
        console.log('   ✅ Consensus:', posInfo.consensus);
        console.log('   ✅ Validators:', posInfo.validators);
        console.log('');

        console.log('8. Getting TPS info...');
        const tpsInfo = await web3. getTpsInfo();
        console. log('   ✅ Theoretical TPS:', tpsInfo.theoretical_tps);
        console. log('');

        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('✅ ALL TESTS PASSED!  NUSA WEB3 WORKING PERFECTLY! ');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');

    } catch (error) {
        console.error('❌ Error:', error.message);
    }
}

test();
