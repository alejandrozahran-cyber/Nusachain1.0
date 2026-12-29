// All keys are fixed, disposable test material. Only loopback RPC fixtures.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  addressFromHybridPubkeys, blake3, buildSignedTx, buildHybridSignedTx,
  canonicalModulePayload, canonicalModulePqPayload, signedModuleHeaders,
} from "./lib.mjs";
import { loadRustHybridBackup, parseRustHybridBackup } from "./pq-local.mjs";
import { NusaClient } from "../web3-client/index.mjs";

const fixture = JSON.parse(fs.readFileSync(new URL("./fixtures/hybrid-v4-interop.json",import.meta.url),"utf8"));
// Independent public-only preflight: derive identity commitments and
// verify the existing Rust fixture with the native providers before any
// disposable seed is made available. These are NOT live request credentials.
const sample = fixture.rustHeaders;
const publicEd = Buffer.from(sample["x-nusa-pubkey"].slice(2), "hex");
const publicPq = Buffer.from(sample["x-nusa-mldsa44-pubkey"].slice(2), "hex");
const edPublicOnly = crypto.createPublicKey({key: Buffer.concat([
  Buffer.from("302a300506032b6570032100", "hex"), publicEd]), format:"der", type:"spki"});
const pqPublicOnly = crypto.createPublicKey({key: Buffer.concat([
  Buffer.from("30820532300b06096086480165030403110382052100", "hex"), publicPq]), format:"der", type:"spki"});
assert.equal(edPublicOnly.asymmetricKeyType,"ed25519");
assert.equal(pqPublicOnly.asymmetricKeyType,"ml-dsa-44");
assert.equal(addressFromHybridPubkeys(publicEd,publicPq),fixture.address);
assert.notEqual(addressFromHybridPubkeys(publicEd,publicPq),fixture.ed25519Address);
for (const headers of [fixture.rustHeaders,fixture.nodeHeaders]) {
  assert.equal(headers["x-nusa-signer"],fixture.address);
  assert.equal(headers["x-nusa-pubkey"],sample["x-nusa-pubkey"]);
  assert.equal(headers["x-nusa-mldsa44-pubkey"],sample["x-nusa-mldsa44-pubkey"]);
  const edPayload=Buffer.from(canonicalModulePayload("POST",fixture.path,fixture.body,String(fixture.nonce),fixture.timestamp,fixture.chainId));
  const pqPayload=Buffer.from(canonicalModulePqPayload("POST",fixture.path,fixture.body,String(fixture.nonce),fixture.timestamp,fixture.chainId));
  assert.ok(crypto.verify(null,edPayload,edPublicOnly,Buffer.from(headers["x-nusa-signature"].slice(2),"hex")));
  assert.ok(crypto.verify(null,pqPayload,pqPublicOnly,Buffer.from(headers["x-nusa-mldsa44-sig"].slice(2),"hex")));
  assert.equal(crypto.verify(null,Buffer.concat([pqPayload, Buffer.from("!")]),pqPublicOnly,Buffer.from(headers["x-nusa-mldsa44-sig"].slice(2),"hex")),false);
}
const edHex = "81".repeat(32), pqHex = "82".repeat(32);
const text = [
  "NUSA_SIG_ALG=ml-dsa-44", "NUSA_PQ_SCHEME=ml-dsa-44",
  "NUSA_PQ_PUBKEY="+sample["x-nusa-mldsa44-pubkey"],
  "NUSA_ED25519_PUBKEY="+sample["x-nusa-pubkey"],
  "NUSA_ED25519_ADDRESS="+fixture.ed25519Address,
  "NUSA_HYBRID_ADDRESS="+fixture.address,
  "NUSA_PRIVKEY=0x"+edHex,
  "NUSA_PQ_PRIVKEY=0x"+pqHex,
].join("\n")+"\n";
const hybrid = parseRustHybridBackup(text);
assert.equal(hybrid.address,fixture.address);
assert.equal(hybrid.ed25519Address,fixture.ed25519Address);
assert.equal(hybrid.pqSigner.scheme,"ml-dsa-44");
assert.equal(hybrid.keypair.seed,undefined);
assert.equal(addressFromHybridPubkeys(hybrid.keypair.publicKeyBytes,hybrid.pqSigner.publicKeyBytes),fixture.address);
const mutatedCopy=hybrid.pqSigner.publicKeyBytes;
mutatedCopy.fill(0);
assert.equal(hybrid.pqSigner.publicKeyBytes.toString("hex"),sample["x-nusa-mldsa44-pubkey"].slice(2));

function verifyNative(raw) {
  const bytes=Buffer.from(raw.slice(2),"hex");
  const unsignedLength=bytes.length-2-2420-64;
  const unsigned=bytes.subarray(0,unsignedLength);
  assert.equal(bytes[0],4);
  assert.equal(bytes.readUInt32BE(1),fixture.chainId);
  assert.equal(bytes.readUInt16BE(unsignedLength),2420);
  assert.equal("0x"+blake3(unsigned).toString("hex"),fixture.txHash);
  const edPub=crypto.createPublicKey(hybrid.keypair.privateKey);
  const pqPub=crypto.createPublicKey({key:Buffer.concat([Buffer.from("30820532300b06096086480165030403110382052100","hex"),hybrid.pqSigner.publicKeyBytes]),format:"der",type:"spki"});
  const edMsg=blake3(Buffer.concat([Buffer.from("nusa-tx-ed25519:mldsa44:v4"),unsigned]));
  const pqMsg=blake3(Buffer.concat([Buffer.from("nusa-tx-pq:mldsa44:v4"),unsigned]));
  const pqSig=bytes.subarray(unsignedLength+2,unsignedLength+2+2420);
  assert.ok(crypto.verify(null,edMsg,edPub,bytes.subarray(-64)));
  assert.ok(crypto.verify(null,pqMsg,pqPub,pqSig));
  const tampered=Buffer.from(pqSig); tampered[0]^=1;
  assert.equal(crypto.verify(null,pqMsg,pqPub,tampered),false);
}
function verifyModule(headers, body=fixture.body,nonce=fixture.nonce,timestamp=fixture.timestamp) {
  assert.equal(headers["x-nusa-signer"],fixture.address);
  assert.equal(headers["x-nusa-mldsa44-pubkey"],sample["x-nusa-mldsa44-pubkey"]);
  assert.equal(headers["x-nusa-pubkey"],sample["x-nusa-pubkey"]);
  const edPub=crypto.createPublicKey(hybrid.keypair.privateKey);
  const pqPub=crypto.createPublicKey({key:Buffer.concat([Buffer.from("30820532300b06096086480165030403110382052100","hex"),hybrid.pqSigner.publicKeyBytes]),format:"der",type:"spki"});
  const edMsg=Buffer.from(canonicalModulePayload("POST",fixture.path,body,String(nonce),timestamp,fixture.chainId));
  const pqMsg=Buffer.from(canonicalModulePqPayload("POST",fixture.path,body,String(nonce),timestamp,fixture.chainId));
  assert.ok(crypto.verify(null,edMsg,edPub,Buffer.from(headers["x-nusa-signature"].slice(2),"hex")));
  assert.ok(crypto.verify(null,pqMsg,pqPub,Buffer.from(headers["x-nusa-mldsa44-sig"].slice(2),"hex")));
  assert.equal(crypto.verify(null,Buffer.concat([pqMsg,Buffer.from("!")]),pqPub,Buffer.from(headers["x-nusa-mldsa44-sig"].slice(2),"hex")),false);
}
verifyNative(fixture.rustRaw);
verifyNative(fixture.nodeRaw);
verifyModule(fixture.rustHeaders);
verifyModule(fixture.nodeHeaders);
const txArgs={to:fixture.to,amount:BigInt(fixture.amount),fee:BigInt(fixture.fee),sequence:fixture.sequence,memo:fixture.memo,chainId:fixture.chainId};
verifyNative(buildHybridSignedTx(hybrid.keypair,hybrid.pqSigner,txArgs).raw);
verifyModule(signedModuleHeaders(hybrid.keypair,fixture.path,fixture.body,String(fixture.nonce),fixture.timestamp,{chainId:fixture.chainId,pqPubkey:hybrid.pqSigner.publicKeyBytes,pqSign:hybrid.pqSigner.sign,pqScheme:"ml-dsa-44"}));
assert.throws(()=>buildSignedTx(hybrid.keypair,txArgs), /explicit ML-DSA/);
assert.throws(()=>signedModuleHeaders(hybrid.keypair,fixture.path,fixture.body,"1",fixture.timestamp), /incomplete ML-DSA/);
assert.throws(()=>buildHybridSignedTx(hybrid.keypair,{scheme:"ml-dsa-44",publicKeyBytes:Buffer.alloc(1312),sign:()=>Buffer.alloc(2420)},txArgs),/account mismatch/);

// Non-evaluated strict metadata parser and fail-closed identity pairing.
for(const bad of [
  text+"NUSA_PRIVKEY=0x"+edHex+"\n",
  text+"UNKNOWN=ignored\n",
  text.replace("NUSA_PQ_SCHEME=ml-dsa-44","NUSA_PQ_SCHEME=dilithium2"),
  text.replace("NUSA_PQ_PRIVKEY=0x"+pqHex,"NUSA_PQ_PRIVKEY=0x"+"83".repeat(32)),
  text.replace("NUSA_PRIVKEY=0x"+edHex,"NUSA_PRIVKEY=0x"+"83".repeat(32)),
  text.replace(fixture.address,fixture.ed25519Address),
  text.replace("NUSA_PQ_PRIVKEY=0x"+pqHex,"NUSA_PQ_PRIVKEY=$(echo anything)"),
  text+"\n",
]) assert.throws(()=>parseRustHybridBackup(bad));

const temp=fs.mkdtempSync(path.join(os.tmpdir(),"zarax-node-pq-test-"));
const backup=path.join(temp,"hybrid.env");
const cli=fileURLToPath(new URL("./nusa-wallet.mjs",import.meta.url));
fs.writeFileSync(backup,text,{mode:0o600});
const originalHash=crypto.createHash("sha256").update(fs.readFileSync(backup)).digest("hex");
try{
  assert.equal(loadRustHybridBackup(backup).address,fixture.address);
  const link=path.join(temp,"link.env");fs.symlinkSync(backup,link);
  assert.throws(()=>loadRustHybridBackup(link));
  fs.chmodSync(backup,0o644);
  assert.throws(()=>loadRustHybridBackup(backup),/owner-only/);
  fs.chmodSync(backup,0o400);
  assert.equal(loadRustHybridBackup(backup).address,fixture.address);
  fs.chmodSync(backup,0o600);
  const alias = path.join(temp,"aliased.env");
  fs.linkSync(backup,alias);
  assert.equal(fs.statSync(backup).nlink,2);
  assert.throws(()=>loadRustHybridBackup(backup),/single-link/);
  assert.throws(()=>loadRustHybridBackup(alias),/single-link/);
  assert.equal(crypto.createHash("sha256").update(fs.readFileSync(alias)).digest("hex"),originalHash);
  fs.unlinkSync(alias); // disposable test alias only
  assert.equal(loadRustHybridBackup(backup).address,fixture.address);
  for (const [name, bytes] of [
    ["invalid-utf8",Buffer.concat([Buffer.from(text),Buffer.from([0xff])])],
    ["bom",Buffer.concat([Buffer.from([0xef,0xbb,0xbf]),Buffer.from(text)])],
    ["oversized",Buffer.alloc(8193,0x41)],
  ]) {
    const invalid = path.join(temp,name);
    fs.writeFileSync(invalid,bytes,{mode:0o600});
    assert.throws(()=>loadRustHybridBackup(invalid));
    assert.deepEqual(fs.readFileSync(invalid),bytes);
  }
  assert.throws(()=>loadRustHybridBackup(temp));

  // Real requests sent by SDK and CLI to a loopback-only mock RPC; no
  // private seed or local backup path is permitted in request content.
  const calls=[];
  const server=http.createServer(async(req,res)=>{
    let chunks=[];for await(const chunk of req) chunks.push(chunk);
    const body=Buffer.concat(chunks).toString("utf8");
    assert.ok(!body.includes(edHex)&&!body.includes(pqHex)&&!body.includes(backup));
    res.setHeader("content-type","application/json");
    if(req.url!=="/"){
      calls.push({method:"module",path:req.url,headers:req.headers,body});
      res.end(JSON.stringify({ok:true}));return;
    }
    const request=JSON.parse(body);calls.push(request);
    const result={
      eth_chainId:"0x"+fixture.chainId.toString(16),
      nusa_getSequence:String(fixture.sequence),
      nusa_getBalance:"100000",
      nusa_sendRawTx:fixture.txHash,
    }[request.method];
    res.end(JSON.stringify({jsonrpc:"2.0",id:request.id,result}));
  });
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
  try{
    const rpcUrl="http://127.0.0.1:"+server.address().port;
    const client=new NusaClient({rpcUrl,expectedChainId:fixture.chainId,requirePq:true});
    const result=await client.sendHybridTransfer({keypair:hybrid.keypair,pqSigner:hybrid.pqSigner,to:fixture.to,amountNative:String(fixture.amount),feeNative:String(fixture.fee),memo:fixture.memo});
    assert.equal(result.from,fixture.address);assert.equal(result.version,4);
    assert.deepEqual(calls.find(c=>c.method==="nusa_getSequence").params,[fixture.address]);
    verifyNative(calls.find(c=>c.method==="nusa_sendRawTx").params[0]);
    const before=calls.length;
    await assert.rejects(()=>client.sendTransfer({keypair:hybrid.keypair,to:fixture.to,amountNative:1}),/sendHybridTransfer/);
    await assert.rejects(()=>client.sendHybridTransfer({keypair:hybrid.keypair,pqSigner:hybrid.pqSigner,to:fixture.to,amountNative:1,expectedChainId:fixture.chainId+1}),/pinned expectedChainId/);
    assert.equal(calls.length,before,"required PQ mismatch must not reach RPC");
    const unpinnedPolicy=new NusaClient({rpcUrl,expectedChainId:fixture.chainId});
    await assert.rejects(()=>unpinnedPolicy.sendHybridTransfer({keypair:hybrid.keypair,pqSigner:hybrid.pqSigner,to:fixture.to,amountNative:1,expectedChainId:fixture.chainId+1}),/chain id mismatch/);
    assert.equal(calls.slice(before).filter(c=>c.method==="nusa_sendRawTx").length,0);
    const rawBefore=calls.length;
    const altered=Buffer.from(fixture.rustRaw.slice(2),"hex");
    altered.writeUInt32BE(fixture.chainId+1,1);
    await assert.rejects(()=>client.sendRawTx("0x"+altered.toString("hex")),/PQ-required/);
    assert.equal(calls.length,rawBefore);
    // Existing public fixture is only submitted to the loopback fake RPC;
    // the policy does not claim to validate signatures itself.
    assert.equal(await client.sendRawTx(fixture.rustRaw),fixture.txHash);
    assert.equal(calls.at(-1).method,"nusa_sendRawTx");
    verifyNative(calls.at(-1).params[0]);
    function runCli(...args){
      return new Promise((resolve,reject)=>{
        const child=spawn(process.execPath,[cli,...args,"--hybrid-backup",backup],{
          env:{PATH:process.env.PATH,NUSA_RPC_URL:rpcUrl,NUSA_CHAIN_ID:String(fixture.chainId),NUSA_REQUIRE_PQ:"true"},stdio:["ignore","pipe","pipe"],
        });
        let out="",err="";child.stdout.on("data",c=>out+=c);child.stderr.on("data",c=>err+=c);
        child.on("error",reject);child.on("close",code=>{
          assert.ok(!out.includes(edHex)&&!err.includes(edHex)&&!out.includes(pqHex)&&!err.includes(pqHex));
          resolve({code,out,err});
        });
      });
    }
    // CLI policy must stop classical key generation, identity selection
    // and signing before any file access, RPC or output when PQ is required.
    // Use only disposable fixture paths and a loopback fake RPC.
    function runPolicy(env, ...args) {
      return new Promise((resolve,reject)=>{
        const child=spawn(process.execPath,[cli,...args],{
          env:{PATH:process.env.PATH,NUSA_RPC_URL:rpcUrl,NUSA_CHAIN_ID:String(fixture.chainId),...env},
          stdio:["ignore","pipe","pipe"],
        });
        let out="",err="";child.stdout.on("data",c=>out+=c);child.stderr.on("data",c=>err+=c);
        child.on("error",reject);child.on("close",code=>resolve({code,out,err}));
      });
    }
    const policyStart=calls.length;
    const missing=path.join(temp,"must-not-read.json");
    const newFile=path.join(temp,"must-not-create.json");
    for (const policy of ["true"," TRUE ","malformed"]) {
      const env={NUSA_REQUIRE_PQ:policy};
      for (const args of [
        ["address","--key",edHex],
        ["address","--keyfile",missing],
        ["send","--keyfile",missing,"--to",fixture.to,"--amount","1"],
        ["module","--keyfile",missing,"--path",fixture.path,"--body",fixture.body],
        ["token-create","--keyfile",missing,"--name","T","--symbol","T","--supply","1"],
        ["token-transfer","--keyfile",missing,"--token",fixture.to,"--to",fixture.to,"--amount","1"],
        ["create","--out",newFile,"--no-mnemonic","--plaintext"],
        ["import","--out",newFile],
        ["import-mnemonic","--out",newFile],
        ["migrate","--keyfile",missing,"--out",newFile],
      ]) {
        const result=await runPolicy(env,...args);
        assert.notEqual(result.code,0);
        assert.match(result.err,/PQ policy|PQ-required/);
        assert.equal(result.out,"");
        assert.equal(fs.existsSync(newFile),false);
      }
    }
    for (const env of [
      {NUSA_SIG_ALG:"ml-dsa-44"}, {NUSA_PQ_SCHEME:"ml-dsa-44"},
      {NUSA_PQ_PRIVKEY:"synthetic-ignored"}, {NUSA_HYBRID_BACKUP:"synthetic-ignored"},
    ]) {
      const result=await runPolicy(env,"create","--out",newFile,"--no-mnemonic","--plaintext");
      assert.notEqual(result.code,0);
      assert.match(result.err,/classical keyfile/);
      assert.equal(fs.existsSync(newFile),false);
    }
    const publicConfig={NUSA_REQUIRE_PQ:"true",NUSA_PQ_SCHEME:"ml-dsa-44",
      NUSA_PQ_PUBKEY:sample["x-nusa-mldsa44-pubkey"]};
    const derived=await runPolicy(publicConfig,"address","--key",edHex);
    assert.equal(derived.code,0);
    assert.equal(JSON.parse(derived.out).address,fixture.address);
    for (const env of [publicConfig,{...publicConfig,NUSA_SIG_ALG:"ed25519"},
      {...publicConfig,NUSA_PQ_PUBKEY:"00"},{...publicConfig,NUSA_PQ_PRIVKEY:"synthetic-ignored"}]) {
      const result=await runPolicy(env,"send","--keyfile",missing,"--amount","1","--to",fixture.to);
      assert.notEqual(result.code,0);
      assert.match(result.err,/PQ-required/);
      assert.equal(result.out,"");
    }
    const requiredIdentity=await runPolicy({NUSA_REQUIRE_PQ:"true"},"address","--hybrid-backup",backup);
    assert.equal(requiredIdentity.code,0);
    assert.equal(JSON.parse(requiredIdentity.out).address,fixture.address);
    assert.equal(calls.length,policyStart);
    const publicRead=await runPolicy({NUSA_REQUIRE_PQ:"true"},"balance","--address",fixture.address);
    assert.equal(publicRead.code,0);
    assert.equal(JSON.parse(publicRead.out).address,fixture.address);
    calls.length=policyStart;
    const beforeIdentityCheck=calls.length;
    let reply=await runCli("address");
    assert.equal(reply.code,0);
    const identity=JSON.parse(reply.out);
    assert.equal(identity.address,fixture.address);
    assert.equal(identity.ed25519_address,fixture.ed25519Address);
    assert.equal(identity.public_key,sample["x-nusa-pubkey"]);
    assert.equal(identity.pq_public_key,sample["x-nusa-mldsa44-pubkey"]);
    assert.equal(calls.length,beforeIdentityCheck,"operator preflight must not contact RPC");
    calls.length=0;reply=await runCli("balance");
    assert.equal(reply.code,0);assert.equal(JSON.parse(reply.out).address,fixture.address);
    assert.deepEqual(calls.find(c=>c.method==="nusa_getBalance").params,[fixture.address]);
    calls.length=0;reply=await runCli("send","--to",fixture.to,"--amount",String(fixture.amount),"--fee",String(fixture.fee),"--memo",fixture.memo);
    assert.equal(reply.code,0);assert.equal(JSON.parse(reply.out).from,fixture.address);
    assert.deepEqual(calls.find(c=>c.method==="nusa_getSequence").params,[fixture.address]);
    verifyNative(calls.find(c=>c.method==="nusa_sendRawTx").params[0]);
    calls.length=0;reply=await runCli("module","--path",fixture.path,"--body",fixture.body,"--nonce",String(fixture.nonce));
    assert.equal(reply.code,0);
    const request=calls.find(c=>c.method==="module");
    verifyModule(request.headers,request.body,fixture.nonce,Number(request.headers["x-nusa-timestamp"]));
    calls.length=0;reply=await runCli("send","--to",fixture.to,"--amount","1","--keyfile","other.json");
    assert.notEqual(reply.code,0);assert.equal(calls.length,0);
    // Actual external command signing through the same CLI + loopback
    // mock. The public synthetic Ed/PQ fixture is never sent to a real node.
    if (process.platform !== "win32") {
      const externalFile=path.join(temp,"external-fixture.mjs");
      const externalMarker="DISPOSABLE_EXTERNAL_CLI_DIAGNOSTIC";
      fs.writeFileSync(externalFile,`
import crypto from "node:crypto";
import fs from "node:fs";
if (process.argv[2] === "fail") {
  console.error(${JSON.stringify(externalMarker)});
  console.log(${JSON.stringify(externalMarker)});
  process.exit(7);
}
if (process.env.NUSA_WALLET_PASSWORD !== undefined || process.env.RPC_API_KEY !== undefined) process.exit(8);
const input = Buffer.from(fs.readFileSync(0, "utf8").trim(), "hex");
const key = crypto.createPrivateKey({key: Buffer.from(
  "3034020100300b060960864801650304031104228020" + "82".repeat(32), "hex"),
  format:"der",type:"pkcs8"});
process.stdout.write(crypto.sign(null,input,key).toString("hex")+"\\n");
`,{mode:0o600});
      const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
      const command=mode=>"exec "+quote(process.execPath)+" "+quote(externalFile)+" "+mode;
      const env={...publicConfig,NUSA_WALLET_PASSWORD:externalMarker,RPC_API_KEY:externalMarker};
      const sendArgs=["send","--key",edHex,"--to",fixture.to,"--amount",String(fixture.amount),
        "--fee",String(fixture.fee),"--memo",fixture.memo];
      const moduleArgs=["module","--key",edHex,"--path",fixture.path,"--body",fixture.body,"--nonce",String(fixture.nonce)];
      calls.length=0;
      let externalResult=await runPolicy({...env,NUSA_PQ_SIGN_CMD:command("sign")},...sendArgs);
      assert.equal(externalResult.code,0);
      assert.equal(JSON.parse(externalResult.out).from,fixture.address);
      verifyNative(calls.find(c=>c.method==="nusa_sendRawTx").params[0]);
      calls.length=0;
      externalResult=await runPolicy({...env,NUSA_PQ_SIGN_CMD:command("sign")},...moduleArgs);
      assert.equal(externalResult.code,0);
      const externalRequest=calls.find(c=>c.method==="module");
      verifyModule(externalRequest.headers,externalRequest.body,fixture.nonce,Number(externalRequest.headers["x-nusa-timestamp"]));
      for (const args of [sendArgs,moduleArgs]) {
        calls.length=0;
        externalResult=await runPolicy({...env,NUSA_PQ_SIGN_CMD:command("fail")},...args);
        assert.notEqual(externalResult.code,0);
        assert.match(externalResult.err,/PQ signer command failed/);
        assert.ok(!externalResult.err.includes(externalMarker)&&!externalResult.out.includes(externalMarker));
        assert.equal(calls.filter(c=>c.method==="nusa_sendRawTx"||c.method==="module").length,0);
      }
    }
    assert.equal(crypto.createHash("sha256").update(fs.readFileSync(backup)).digest("hex"),originalHash);
  }finally{await new Promise(resolve=>server.close(resolve));}
}finally{fs.rmSync(temp,{recursive:true});}
console.log("local PQ v4 interoperability: Rust public vectors, native Node provider, SDK/CLI loopback and rejection checks passed");

await import("./pq-external.test.mjs");
