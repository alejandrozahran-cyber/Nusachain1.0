import assert from 'node:assert/strict';
import http from 'node:http';
import { NusaClient, RpcError } from './index.mjs';
const s=http.createServer();await new Promise(r=>s.listen(0,'127.0.0.1',r));const origin=`http://127.0.0.1:${s.address().port}`;await new Promise(r=>s.close(r));
const markers=['fixture-user-marker','fixture-password-marker','fixture-path-marker','fixture-query-marker','fixture-fragment-marker','fixture-error-marker'];
const configured=origin+'/fixture-path-marker?token=fixture-query-marker';
function safe(err) {
  assert.ok(err instanceof RpcError); assert.equal(err.method,'eth_blockNumber');
  for (const marker of markers) assert.ok(!String(err).includes(marker),`diagnostic leaks ${marker}`);
  assert.ok(String(err).includes(origin)); return true;
}
await assert.rejects(new NusaClient({rpcUrl:configured}).blockNumber(),safe);
await assert.rejects(new NusaClient({rpcUrl:origin.replace('://','://fixture-user-marker:fixture-password-marker@')+'/fixture-path-marker?x=fixture-query-marker#fixture-fragment-marker',fetchImpl:async()=>{const err=new Error('fixture-error-marker');err.cause={code:'fixture-error-marker'};throw err}}).blockNumber(),safe);
let target;
const fake=new NusaClient({rpcUrl:configured,fetchImpl:async (url,init)=>{target=url;const {id}=JSON.parse(init.body);return new Response(JSON.stringify({jsonrpc:'2.0',id,result:'0x1'}))}});
assert.equal(await fake.blockNumber(),1n);assert.equal(target,configured);
await assert.rejects(new NusaClient({rpcUrl:'invalid-fixture-path-marker',fetchImpl:async()=>{throw null}}).blockNumber(),err=>{assert.ok(err instanceof RpcError);assert.ok(String(err).includes('configured node'));assert.ok(!String(err).includes('fixture-path-marker'));return true});
console.log('PASS: SDK local transport errors exclude URL credentials and arbitrary transport error strings; request URL unchanged');
