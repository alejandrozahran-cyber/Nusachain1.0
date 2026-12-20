const { Web3 } = require('web3');
require('dotenv'). config();

// Configure provider with proper settings
const provider = new Web3.providers.HttpProvider(
    process.env.RPC_URL || 'http://localhost:8545',
    {
        keepAlive: true,
        timeout: 20000,
        headers: [
            {
                name: 'Content-Type',
                value: 'application/json'
            }
        ]
    }
);

const web3 = new Web3(provider);

async function testConnection() {
    console.log('╔═══════════════════════════════════════════════════════════╗');
    console. log('║       🔌 NUSA CHAIN - WEB3 CONNECTION TEST 🔌             ║');
    console. log('╚═══════════════════════════════════════════════════════════╝');
    console. log('');

    try {
        console.log('Testing connection to:', process.env.RPC_URL || 'http://localhost:8545');
        console.log('');

        console.log('1. Getting block number...');
        const blockNumber = await web3.eth.getBlockNumber();
        console.log('   ✅ Block Number:', blockNumber. toString());
        console.log('');

        console.log('2. Getting chain ID...');
        const chainId = await web3. eth.getChainId();
        console.log('   ✅ Chain ID:', chainId. toString());
        console.log('');

        console.log('3. Getting accounts...');
        const accounts = await web3.eth.getAccounts();
        console.log('   ✅ Accounts:', accounts.length);
        if (accounts.length > 0) {
            console.log('   First account:', accounts[0]);
        }
        console.log('');

        console.log('4.  Getting gas price...');
        const gasPrice = await web3.eth. getGasPrice();
        console.log('   ✅ Gas Price:', web3.utils. fromWei(gasPrice, 'gwei'), 'Gwei');
        console.log('');

        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('✅ ALL TESTS PASSED - WEB3 CONNECTED TO NUSA CHAIN!');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');

    } catch (error) {
        console.error('❌ Connection failed:', error.message);
        console.error('');
        console.error('Debug info:');
        console.error('  Provider URL:', provider.clientUrl);
        console.error('  Error details:', error);
        process.exit(1);
    }
}

testConnection();
