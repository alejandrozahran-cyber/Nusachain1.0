const axios = require('axios');
require('dotenv').config();

const RPC_URL = process.env.RPC_URL || 'http://localhost:8545';

class NusaWeb3 {
    async call(method, params = []) {
        try {
            const response = await axios. post(RPC_URL, {
                jsonrpc: '2.0',
                method: method,
                params: params,
                id: 1
            }, {
                headers: { 'Content-Type': 'application/json' }
            });
            return response.data.result;
        } catch (error) {
            throw new Error(`RPC error: ${error.message}`);
        }
    }

    async getBlockNumber() {
        const result = await this.call('eth_blockNumber');
        return parseInt(result, 16);
    }

    async getChainId() {
        const result = await this.call('eth_chainId');
        return parseInt(result, 16);
    }

    async getAccounts() {
        return await this.call('eth_accounts');
    }

    async getBalance(address) {
        const result = await this.call('eth_getBalance', [address, 'latest']);
        return BigInt(result);
    }

    async nusaGetBalance(address) {
        const result = await this.call('nusa_getBalance', [address]);
        if (result === null || result === undefined) {
            return null;
        }
        return BigInt(result);
    }

    async nusaGetSequence(address) {
        const result = await this.call('nusa_getSequence', [address]);
        if (result === null || result === undefined) {
            return null;
        }
        return BigInt(result);
    }

    async nusaSendRawTx(rawHex) {
        return await this.call('nusa_sendRawTx', [rawHex]);
    }

    async getGasPrice() {
        const result = await this.call('eth_gasPrice');
        return BigInt(result);
    }

    async estimateGas(tx) {
        const result = await this.call('eth_estimateGas', [tx]);
        return parseInt(result, 16);
    }

    async sendTransaction(tx) {
        return await this.call('eth_sendTransaction', [tx]);
    }

    async getTokenInfo() {
        return await this. call('nusa_tokenInfo');
    }

    async getPosInfo() {
        return await this.call('nusa_posInfo');
    }

    async getTpsInfo() {
        return await this.call('nusa_tpsInfo');
    }

    // Utility: Convert to Wei
    toWei(amount, unit = 'ether') {
        const units = {
            wei: 1n,
            gwei: 1000000000n,
            ether: 1000000000000000000n
        };
        
        // Convert to string and handle decimals
        const amountStr = amount.toString();
        const unitMultiplier = units[unit];
        
        if (amountStr.includes('.')) {
            // Handle decimal numbers
            const [whole, decimal] = amountStr.split('.');
            const wholeWei = BigInt(whole) * unitMultiplier;
            
            // Calculate decimal part
            const decimalPadded = decimal.padEnd(18, '0'). slice(0, 18);
            const decimalWei = BigInt(decimalPadded) * (unitMultiplier / 1000000000000000000n);
            
            return wholeWei + decimalWei;
        } else {
            return BigInt(amount) * unitMultiplier;
        }
    }

    // Utility: Convert from Wei
    fromWei(wei, unit = 'ether') {
        const units = {
            wei: 1n,
            gwei: 1000000000n,
            ether: 1000000000000000000n
        };
        return Number(wei) / Number(units[unit]);
    }
}

module.exports = NusaWeb3;
