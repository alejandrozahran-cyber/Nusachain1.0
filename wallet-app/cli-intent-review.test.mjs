import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import http from "node:http";
import { keypairFromSeed } from "./lib.mjs";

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
