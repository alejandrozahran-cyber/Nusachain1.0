import test from "node:test";
import assert from "node:assert/strict";
import { randomUUID, sign } from "node:crypto";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { keypairFromSeed } from "../wallet-app/lib.mjs";
import { StagingEnrollmentVerifier, signalHash } from "./verifier.mjs";

const T = 1800000000;
const accountA = keypairFromSeed(Buffer.alloc(32, 1));
const accountB = keypairFromSeed(Buffer.alloc(32, 2));
const config = {
  appId: "app_fixture", rpId: "rp_fixture", action: "ubi-enroll",
  chainFingerprint: "a".repeat(64),
  signRequest: async () => ({ nonce: randomUUID(), sig: "fixture-not-a-real-signature",
    createdAt: T, expiresAt: T + 600 }),
  now: () => T,
};
function makePayload(challenge, account = accountA, nullifier = "0x0123") {
  const result = {
    protocol_version: "4.0", nonce: challenge.rp_context.nonce,
    action: challenge.action, environment: "staging",
    responses: [{ identifier: "proof_of_human", issuer_schema_id: 1,
      expires_at_min: T, nullifier, signal_hash: signalHash(challenge.signal),
      proof: ["0x1","0x2","0x3","0x4","0x5"] }],
  };
  return { id: challenge.id, publicKeyHex: account.publicKeyBytes.toString("hex"),
    signatureHex: sign(null, Buffer.from(challenge.ownership_message), account.privateKey).toString("hex"), result };
}
function mockOK(url, options) {
  assert.equal(url, "https://developer.world.org/api/v4/verify/rp_fixture");
  assert.equal(options.method, "POST");
  assert.equal(options.redirect, "error");
  assert.equal(options.headers["accept-encoding"], "identity");
  const p = JSON.parse(options.body);
  return Response.json({ success: true, environment: p.environment,
    action: p.action, results: [{ success: true, identifier: "proof_of_human",
      nullifier: p.responses[0].nullifier }] });
}
function setup(t, override = {}) {
  const dir = mkdtempSync(join(tmpdir(), "zarax-ubi-staging-"));
  const databasePath = join(dir, "enrollments.db");
  const args = {...config, databasePath, fetchImpl: mockOK, ...override};
  let current = new StagingEnrollmentVerifier(args);
  t.after(() => { current.close(); rmSync(dir,{recursive:true,force:true}); });
  return { get verifier(){ return current; }, databasePath,
    restart(extra = {}){ current.close(); current = new StagingEnrollmentVerifier({...args,...extra}); } };
}
test("staging enrollment verifies Ed25519 ownership, pinned upstream, no proof storage", async t => {
  const ctx = setup(t);
  const c = await ctx.verifier.issue(accountA.address);
  const payload = makePayload(c);
  payload.result.responses[0].proof = ["1","2","3","4","5"];
  const r = await ctx.verifier.verify(payload);
  assert.equal(r.status, "staging-verified");
  assert.equal(r.usable_for_chain, false);
  assert.equal(r.address, accountA.address);
  assert.match(r.nullifier_digest, /^[a-f0-9]{64}$/);
  await assert.rejects(ctx.verifier.verify(payload));
  ctx.restart();
  await assert.rejects(ctx.verifier.issue(accountA.address));
  const b = await ctx.verifier.issue(accountB.address);
  await assert.rejects(ctx.verifier.verify(makePayload(b,accountB,"291")));
  const db = new DatabaseSync(ctx.databasePath,{readOnly:true});
  assert.equal(db.prepare("SELECT count(*) AS n FROM verified_enrollments").get().n,1);
  db.close();
  const bytes = readFileSync(ctx.databasePath);
  assert.equal(bytes.includes(Buffer.from("fixture-not-a-real-signature")),false);
  assert.equal(bytes.includes(Buffer.from(payload.signatureHex)),false);
  assert.equal(bytes.includes(Buffer.from(JSON.stringify(payload.result))),false);
});

test("rejects cross-address wallet signature, invalid proof shape and incorrect RP context before network",async t => {
  let calls=0;
  const ctx=setup(t,{fetchImpl: (...a)=>{calls++;return mockOK(...a);}});
  const c=await ctx.verifier.issue(accountA.address);
  await assert.rejects(ctx.verifier.verify(makePayload(c,accountB)));
  const mutations = [
    p=>p.protocol_version="3.0", p=>p.environment="production",
    p=>p.action="other", p=>p.nonce="another", p=>p.session_id="session_bad",
    p=>p.responses.push({...p.responses[0]}),
    p=>p.responses[0].identifier="selfie", p=>p.responses[0].issuer_schema_id=11,
    p=>p.responses[0].signal_hash="0x0", p=>p.responses[0].expires_at_min=T-1,
    p=>p.responses[0].proof=[], p=>p.responses[0].nullifier="0x0",
    p=>p.responses[0].nullifier=(1n<<256n).toString(),
    p=>p.unknown_metadata="private-fixture", p=>p.responses[0].extra="private-fixture",
    p=>p.fake_data="x".repeat(70000),
  ];
  for (const mutate of mutations) {
    const p=makePayload(c); mutate(p.result);
    await assert.rejects(ctx.verifier.verify(p));
  }
  assert.equal(calls,0);
});
test("rejects provider-level failures, wrong scope, wrong nullifier and malformed success",async t => {
  const outcomes = [
    ()=>Response.json({success:true,environment:"production",action:config.action,results:[]}),
    ()=>Response.json({success:true,environment:"staging",action:config.action,results:[{success:false,identifier:"proof_of_human",nullifier:"0x123"}]}),
    ()=>Response.json({success:true,environment:"staging",action:"other",results:[{success:true,identifier:"proof_of_human",nullifier:"0x123"}]}),
    ()=>Response.json({success:true,environment:"staging",action:config.action,results:[{success:true,identifier:"proof_of_human",nullifier:"0x456"}]}),
    ()=>Response.json({success:true,environment:"staging",action:config.action,results:[{success:true,identifier:"selfie",nullifier:"0x123"}]}),
    ()=>new Response("not json"), ()=>Response.json({success:true},{status:503}),
    ()=>new Response("x".repeat(70000)), ()=>Promise.reject(new Error("network unavailable")),
  ];
  let next=0;
  const ctx=setup(t,{fetchImpl: ()=>outcomes[next++]()});
  const c=await ctx.verifier.issue(accountA.address);
  for (const _ of outcomes) await assert.rejects(ctx.verifier.verify(makePayload(c)));
  assert.equal(next,outcomes.length);
});
test("expired request and concurrent duplicate nullifier fail closed",async t => {
  let time=T;
  const ctx=setup(t,{now:()=>time});
  const expired=await ctx.verifier.issue(accountA.address);
  time=T+301;
  await assert.rejects(ctx.verifier.verify(makePayload(expired)));
  time=T;
  const a=await ctx.verifier.issue(accountA.address), b=await ctx.verifier.issue(accountB.address);
  const settled=await Promise.allSettled([
    ctx.verifier.verify(makePayload(a,accountA,"0x123")),
    ctx.verifier.verify(makePayload(b,accountB,"0x0123")),
  ]);
  assert.equal(settled.filter(x=>x.status==="fulfilled").length,1);
});
test("database scope cannot be rotated via config to reset nullifier history",async t => {
  const ctx=setup(t);
  await ctx.verifier.verify(makePayload(await ctx.verifier.issue(accountA.address)));
  assert.throws(()=>new StagingEnrollmentVerifier({...config,databasePath:ctx.databasePath,action:"different-action",fetchImpl:mockOK}));
});
test("signal field hash uses Keccak and 256-bit canonical representation", () => {
  assert.equal(signalHash(""),"0x00c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a4");
});

test("provider response boundary rejects ambiguous JSON, invalid bytes and over-budget envelopes without consuming challenge", async t => {
  const body = '{"success":true,"environment":"staging","action":"ubi-enroll","results":[{"success":true,"identifier":"proof_of_human","nullifier":"0x123"}]}';
  const outcomes = [
    () => new Response(body.replace('"success":true', '"success":false,"success":true')),
    () => new Response(body.replace('[{"success":true', '[{"success":false,"success":true')),
    () => new Response(body.replace('"success":true', '"success":false,"\\u0073uccess":true')),
    () => new Response(Buffer.concat([Buffer.from(body.slice(0,-1)+',"extra":"'),Buffer.from([0xff]),Buffer.from('"}')])),
    () => new Response(body.slice(0,-1)+',"extra":'+'['.repeat(130)+'0'+']'.repeat(130)+'}'),
    () => new Response(body.slice(0,-1)+',"extra":1e999}'),
    () => new Response(body,{headers:{"content-encoding":"gzip"}}),
    () => new Response(body,{headers:{"content-length":"65537"}}),
  ];
  let next=0;
  const ctx=setup(t,{fetchImpl: (...args)=>next<outcomes.length?outcomes[next++]():mockOK(...args)});
  const c=await ctx.verifier.issue(accountA.address);
  const payload=makePayload(c);
  for (const _ of outcomes) await assert.rejects(ctx.verifier.verify(payload));
  assert.equal(next,outcomes.length);
  const accepted=await ctx.verifier.verify(payload);
  assert.equal(accepted.status,"staging-verified");
  assert.equal(accepted.usable_for_chain,false);
});
