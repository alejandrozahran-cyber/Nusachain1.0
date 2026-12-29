import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import http from "node:http";
import crypto from "node:crypto";
import { keypairFromSeed, signedModuleHeaders, canonicalModulePayload } from "./lib.mjs";

const cli=fileURLToPath(new URL("./nusa-wallet.mjs",import.meta.url));
const fixture=keypairFromSeed(Buffer.alloc(32,11));
const seed=fixture.seed.toString("hex");
const a=keypairFromSeed(Buffer.alloc(32,12)).address;
const b=keypairFromSeed(Buffer.alloc(32,13)).address;
const chainId=1313376901;

test("wallet command intent is checked before file access or RPC",async t=>{
  const dir=mkdtempSync(join(tmpdir(),"zarax-wallet-cli-intent-"));
  let calls=0,writes=0,lastModuleBody=null;
  const mock=http.createServer(async(req,res)=>{
    calls++;
    let chunks=[];for await(const c of req)chunks.push(c);
    const body=Buffer.concat(chunks).toString("utf8");
    if(req.url==="/fixture"){
      writes++;lastModuleBody=body;res.end('{"success":true}');return;
    }
    const q=JSON.parse(body);
    if(q.method==="nusa_sendRawTx")writes++;
    res.end(JSON.stringify({jsonrpc:"2.0",id:q.id,result:q.method==="eth_chainId"?
      "0x"+chainId.toString(16):q.method==="nusa_sendRawTx"?"0xfixture":"0"}));
  });
  await new Promise(resolve=>mock.listen(0,"127.0.0.1",resolve));
  t.after(async()=>{mock.closeAllConnections();await new Promise(r=>mock.close(r));rmSync(dir,{recursive:true,force:true});});
  function run(args) {
    return new Promise((resolve,reject)=>{
      const p=spawn(process.execPath,[cli,...args],{cwd:dir,env:{
        PATH:process.env.PATH,HOME:dir,NUSA_CHAIN_ID:String(chainId),
        NUSA_RPC_URL:"http://127.0.0.1:"+mock.address().port,
      },stdio:["ignore","ignore","ignore"]});
      const timer=setTimeout(()=>p.kill("SIGKILL"),8000);
      p.once("error",err=>{clearTimeout(timer);reject(err);});
      p.once("close",code=>{clearTimeout(timer);resolve(code);});
    });
  }
  const send=["send","--key",seed,"--to",a,"--amount","1","--sequence","0"];
  const module=["module","--key",seed,"--path","/fixture","--body",'{"amount":1}'];
  const invalid=[
    [...send,"--to",b],[...send,"--amount=2"],[...send,"--ammount","9"],
    [...send,"extra"],[...send,"--keyfile",join(dir,"absent")],
    send.map((v,i)=>i===6?"":v),send.map((v,i)=>i===6?"0x10":v),
    send.map((v,i)=>i===6?(1n<<128n).toString():v),
    [...send,"--wait=false"],[...module,"--nonce"],[...module,"--nonce",(1n<<64n).toString()],
    ["module","--key",seed,"--path","/fixture","--body",'{"amount":1,"\\u0061mount":2}'],
    ["module","--key",seed,"--path","/fixture","--body",'{"value":1e999}'],
    ["module","--key",seed,"--path","/fixture","--body",'[]'],
    ["create","--no-mnemonic","--words","12","--plaintext","--out",join(dir,"contradict.json")],
    ["create","--help","--no-mnemonic","--plaintext","--out",join(dir,"help.json")],
    ["import-mnemonic","--mnemonic","abandon ".repeat(11)+"about","--account","--plaintext","--out",join(dir,"account.json")],
    ["balance","--address",a,"--key",seed],
    ["send","--key",seed,"--to",a],
  ];
  for (const [i,args] of invalid.entries()){
    assert.notEqual(await run(args),0,"invalid fixture "+i);
    assert.equal(calls,0,"unexpected network fixture "+i);
    assert.equal(writes,0);
    assert.deepEqual(readdirSync(dir),[]);
  }
  assert.equal(await run(["create","--help"]),0);
  assert.equal(calls,0);assert.deepEqual(readdirSync(dir),[]);
  assert.equal(await run(send),0);assert.equal(writes,1);
  const precise='{"amount":340282366920938463463374607431768211455}';
  assert.equal(await run(["module","--key",seed,"--path","/fixture","--body",precise,"--nonce","0"]),0);
  assert.equal(writes,2);
  // JSON preflight must not round, rewrite or reserialize the signed body.
  assert.equal(lastModuleBody,precise);
});

const rpcMarker="DISPOSABLE-LOOPBACK-FIXTURE-ONLY";
const directBody='{"amount":340282366920938463463374607431768211455}';
const invalidDirectPaths=["fixture","?query=1","/fixture?query=1","/fixture#fragment","/foo/../fixture","/foo/%2e%2E/fixture","//fixture","/foo\\fixture","/fixture%","/fixture%0z","/fixture{a,b}","/fixture[a]","/fixture-é","/fixture space",'/fixture"'];
function listen(server,port){
  return new Promise((resolve,reject)=>{
    const error=e=>{server.off("listening",ok);reject(e)};
    const ok=()=>{server.off("error",error);resolve()};
    server.once("error",error);server.once("listening",ok);server.listen(port,"127.0.0.1");
  });
}
function close(server){
  return new Promise(r=>{if(!server.listening)return r();server.closeAllConnections();server.close(r)});
}
test("direct module paths stay on chain-verified origin before reading keys or signing",async t=>{
  const dir=mkdtempSync(join(tmpdir(),"zarax-direct-path-"));t.after(()=>rmSync(dir,{recursive:true,force:true}));
  let intended=[],other=[];
  const handler=(list,chainProbe)=>async(req,res)=>{
    let chunks=[];for await(const c of req)chunks.push(c);
    const text=Buffer.concat(chunks).toString("utf8");
    list.push({path:req.url,apiKey:req.headers["x-api-key"],signed:!!req.headers["x-nusa-signature"],signature:req.headers["x-nusa-signature"],nonce:req.headers["x-nusa-nonce"],timestamp:req.headers["x-nusa-timestamp"],body:text});
    if(chainProbe&&(req.url==="/"||req.url==="/prefix/")) {const q=JSON.parse(text);res.end(JSON.stringify({jsonrpc:"2.0",id:q.id,result:"0x"+chainId.toString(16)}));}
    else res.end('{"success":true}');
  };
  let verified,unconfigured,basePort,digit;
  for(let p=4311;p<4399&&!verified;p++){
    const a=http.createServer(handler(intended,true)),b=http.createServer(handler(other,false));
    try {await listen(a,p);await listen(b,p*10+7);verified=a;unconfigured=b;basePort=p;digit="7";}
    catch {await Promise.all([close(a),close(b)]);}
  }
  assert.ok(verified&&unconfigured,"unable to allocate paired mock ports");
  t.after(async()=>{await Promise.all([close(verified),close(unconfigured)])});
  function run(pathName,baseSuffix=""){
    return new Promise((resolve,reject)=>{
      const p=spawn(process.execPath,[cli,"module","--key",fixture.seed.toString("hex"),"--path",pathName,"--body",directBody,"--nonce","0"],{
        cwd:dir,env:{PATH:process.env.PATH,HOME:dir,NUSA_CHAIN_ID:String(chainId),NUSA_RPC_URL:"http://127.0.0.1:"+basePort+baseSuffix,RPC_API_KEY:rpcMarker},stdio:["ignore","ignore","ignore"]});
      const timer=setTimeout(()=>p.kill("SIGKILL"),8000);
      p.once("error",err=>{clearTimeout(timer);reject(err)});
      p.once("close",code=>{clearTimeout(timer);resolve(code)});
    });
  }
  function checkExactSignature(record,signedPath) {
    const publicKey=crypto.createPublicKey({key:Buffer.concat([Buffer.from("302a300506032b6570032100","hex"),fixture.publicKeyBytes]),format:"der",type:"spki"});
    const payload=canonicalModulePayload("POST",signedPath,record.body,record.nonce,record.timestamp,chainId);
    assert.equal(crypto.verify(null,Buffer.from(payload),publicKey,Buffer.from(record.signature.slice(2),"hex")),true);
    const wrong=canonicalModulePayload("POST",signedPath,record.body+" ",record.nonce,record.timestamp,chainId);
    assert.equal(crypto.verify(null,Buffer.from(wrong),publicKey,Buffer.from(record.signature.slice(2),"hex")),false);
  }
  const boundary=await run(digit+"/fixture");
  assert.notEqual(boundary,0);assert.equal(intended.length,0);assert.equal(other.length,0);
  for(const p of invalidDirectPaths){
    assert.notEqual(await run(p),0,p);assert.equal(intended.length,0,p);assert.equal(other.length,0,p);
    assert.throws(()=>signedModuleHeaders(fixture,p,directBody,"0",1,{chainId}),undefined,p);
  }
  for(const suffix of ["?q=1","#fragment"]){
    assert.notEqual(await run("/fixture",suffix),0,suffix);assert.equal(intended.length,0);assert.equal(other.length,0);
  }
  for(const p of ["/fixture","/fixture/%61","/fixture/%2Fkeep%25"]){
    assert.equal(await run(p),0,p);
    assert.equal(intended.at(-1).path,p);
    assert.equal(intended.at(-1).signed,true);
    assert.equal(intended.at(-1).body,directBody);
    checkExactSignature(intended.at(-1),p);
    assert.equal(other.length,0);
  }
  assert.equal(await run("/fixture","/prefix"),0);
  assert.equal(intended.at(-1).path,"/prefix/fixture");
  assert.equal(intended.at(-1).body,directBody);
  checkExactSignature(intended.at(-1),"/fixture");
  assert.equal(other.length,0);
});
