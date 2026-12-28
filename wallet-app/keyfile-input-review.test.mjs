import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { keypairFromSeed, plaintextKeyfile, encryptKeyfile, keypairFromKeyfile, keyfileIdentity } from "./lib.mjs";
const cli=fileURLToPath(new URL("./nusa-wallet.mjs",import.meta.url));
const kp=keypairFromSeed(Buffer.alloc(32,17)); // synthetic
const plain=plaintextKeyfile(kp);
const pw="disposable-review-password";
const enc=encryptKeyfile(kp,pw);
let failures=0, checks=0;
function test(label,fn){checks++;try{fn();console.log("PASS",label)}catch(e){failures++;console.log("FAIL",label)}}
const work=fs.mkdtempSync(path.join(os.tmpdir(),"zrax-key-intake-"));
const run=f=>spawnSync(process.execPath,[cli,"address","--keyfile",f],{
  env:{PATH:process.env.PATH,HOME:work},stdio:["ignore","pipe","pipe"],encoding:"utf8",timeout:1500
});
try{
  const file=path.join(work,"valid.json");fs.writeFileSync(file,JSON.stringify(enc),{mode:0o600});
  test("regular v2 input succeeds without decrypt",()=>assert.equal(run(file).status,0));
  test("legacy unversioned and explicit v1 remain compatible",()=>{
    const {version,...unversioned}=plain;assert.equal(keypairFromKeyfile(plain).address,kp.address);
    assert.equal(keypairFromKeyfile(unversioned).address,kp.address);
  });
  for(const version of [3,"2",0,null]){
    test("explicit unsupported plaintext version refused "+JSON.stringify(version),()=>{
      const x={...plain,version};assert.throws(()=>keypairFromKeyfile(x));assert.throws(()=>keyfileIdentity(x));
    });
  }
  const prefix=JSON.stringify(enc).slice(0,-1);
  const ambiguous=[
    ',"VERSION":2}', ',"\\u0076ersion":2}', ',"\\u212adf":{"name":"scrypt"}}',
    ',"kdf":{"name":"scrypt"}}', ',"extra":{"a":1,"A":2}}',
    ',"extra":[{"same":1,"same":2}]}',
    ',"extra":'+'['.repeat(64)+'0'+']'.repeat(64)+'}'
  ];
  for(const [i,suffix] of ambiguous.entries()){
    test("ambiguous JSON member/nesting refused "+i,()=>{
      const f=path.join(work,"ambiguous-"+i+".json");
      fs.writeFileSync(f,prefix+suffix,{mode:0o600});
      const before=fs.readFileSync(f),r=run(f);
      assert.equal(r.error,undefined);assert.notEqual(r.status,0);
      assert.deepEqual(fs.readFileSync(f),before);
    });
  }
  test("distinct nested member names and escaped text remain compatible",()=>{
    const f=path.join(work,"valid-nested.json");
    fs.writeFileSync(f,JSON.stringify({...enc,extra:[{s:'string "kdf": { [ ]',another:1},{s:2}]}),{mode:0o600});
    assert.equal(run(f).status,0);
  });
  const padded=path.join(work,"oversize.json");fs.writeFileSync(padded,JSON.stringify(enc)+" ".repeat(65536),{mode:0o600});
  test("oversize but otherwise valid JSON refused",()=>{const r=run(padded);assert.equal(r.error,undefined);assert.notEqual(r.status,0)});
  const invalid=path.join(work,"invalid-utf8.json");
  const text=JSON.stringify({...enc,warning:"fixture-sentinel"});
  const parts=text.split("fixture-sentinel");
  fs.writeFileSync(invalid,Buffer.concat([Buffer.from(parts[0]),Buffer.from([255]),Buffer.from(parts[1])]),{mode:0o600});
  test("invalid UTF-8 rejected without replacement",()=>{const r=run(invalid);assert.equal(r.error,undefined);assert.notEqual(r.status,0)});
  if(process.platform==="linux"){
    const link=path.join(work,"alias.json");fs.symlinkSync(file,link);
    test("symlink input refused without touching target",()=>{
      const before=fs.readFileSync(file);assert.notEqual(run(link).status,0);assert.deepEqual(fs.readFileSync(file),before);
    });
    const fifo=path.join(work,"pipe");assert.equal(spawnSync("mkfifo",[fifo]).status,0);
    test("FIFO rejected without blocking",()=>{const r=run(fifo);assert.equal(r.error,undefined);assert.notEqual(r.status,0)});
  }
}finally{fs.rmSync(work,{recursive:true,force:true})}
console.log(JSON.stringify({checks,failures}));if(failures)process.exitCode=1;
