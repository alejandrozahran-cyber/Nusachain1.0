const { Web3 } = require('web3');
const axios = require('axios');
require('dotenv').config();

const web3 = new Web3(process.env.RPC_URL || 'http://localhost:8545');
const rpcUrl = process.env.RPC_URL || 'http://localhost:8545';

async function rpcCall(method) {
    try {
        const response = await axios.post(rpcUrl, {
            jsonrpc: '2.0',
            method: method,
            params: [],
            id: 1
        });
        return response.data.result;
    } catch (error) {
        return null;
    }
}

async function getChainInfo() {
    console.log('╔═══════════════════════════════════════════════════════════╗');
    console.log('║       ⛓️  NUSA CHAIN - COMPLETE INFO ⛓️                    ║');
    console.log('╚═══════════════════════════════════════════════════════════╝');
    console. log('');

    try {
        // Standard blockchain info
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('📊 BLOCKCHAIN INFO');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        
        const blockNumber = await web3.eth.getBlockNumber();
        const chainId = await web3.eth. getChainId();
        const gasPrice = await web3.eth. getGasPrice();
        const accounts = await web3.eth. getAccounts();

        console. log(`Block Number:    ${blockNumber}`);
        console.log(`Chain ID:        ${chainId}`);
        console. log(`Gas Price:       ${web3.utils.fromWei(gasPrice, 'gwei')} Gwei`);
        console.log(`Accounts:        ${accounts.length}`);
        console.log('');

        // Consensus info
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('🔐 CONSENSUS');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        
        const posInfo = await rpcCall('nusa_posInfo');
        if (posInfo) {
            console.log(`Type:            ${posInfo.consensus}`);
            console.log(`Validators:      ${posInfo.validators}`);
            console.log(`Status:          ${posInfo.status}`);
        }
        console.log('');

        // VM info
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('🖥️  VIRTUAL MACHINES');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        
        const evmInfo = await rpcCall('nusa_evmInfo');
        const wasmInfo = await rpcCall('nusa_wasmInfo');
        const moveInfo = await rpcCall('nusa_moveInfo');
        const zkInfo = await rpcCall('nusa_zkInfo');
        
        console.log(`EVM:             ${evmInfo?. status || 'N/A'} (${evmInfo?.version || 'N/A'})`);
        console.log(`WASM:            ${wasmInfo?.status || 'N/A'}`);
        console.log(`Move VM:         ${moveInfo?.status || 'N/A'}`);
        console.log(`zkVM:            ${zkInfo?.status || 'N/A'}`);
        console.log('');

        // Performance
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console. log('⚡ PERFORMANCE');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        
        const tpsInfo = await rpcCall('nusa_tpsInfo');
        const blockTime = await rpcCall('nusa_blockTime');
        
        if (tpsInfo) {
            console.log(`Theoretical TPS: ${tpsInfo. theoretical_tps}`);
            console. log(`Current TPS:     ${tpsInfo.current_tps || 0}`);
        }
        if (blockTime) {
            console.log(`Block Time:      ${blockTime. target}`);
        }
        console. log('');

        // Token standards
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        console.log('🪙 TOKEN STANDARDS');
        console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
        
        const tokenInfo = await rpcCall('nusa_tokenInfo');
        
        if (tokenInfo) {
            console.log(`ERC-20:          ${tokenInfo.erc20_support ? '✅' : '❌'}`);
            console.log(`ERC-721:         ${tokenInfo.erc721_support ? '✅' : '❌'}`);
            console.log(`Status:          ${tokenInfo.status}`);
        }
        console. log('');

        console.log('✅ Chain info retrieved successfully!');

    } catch (error) {
        console.error('❌ Error:', error.message);
    }
}

getChainInfo();
