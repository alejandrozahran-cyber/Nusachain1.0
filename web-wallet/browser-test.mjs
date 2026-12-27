// Optional local Chromium smoke test. Requires Playwright (npm install in an isolated tool environment).
// No real funds, real RPC requests, or persistent browser profile; the RPC fixture is intercepted.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const root = fileURLToPath(new URL('.', import.meta.url));
const server = createServer(async (req, res) => {
  const name = req.url === '/' ? 'index.html' : req.url.slice(1);
  if (!['index.html', 'style.css', 'app.js', 'crypto.js', 'qr.js', 'assets/tokens/ZRAX.svg', 'assets/tokens/ZRAXD.svg', 'assets/tokens/WZRAX.svg'].includes(name)) { res.writeHead(404).end(); return; }
  try {
    res.writeHead(200, {'Content-Type': name.endsWith('.js') ? 'text/javascript' : name.endsWith('.css') ? 'text/css' : name.endsWith('.svg') ? 'image/svg+xml' : 'text/html'});
    res.end(await readFile(path.join(root, name)));
  } catch { res.writeHead(500).end(); }
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const url = 'http://127.0.0.1:' + server.address().port;
let browser;
try {
  browser = await chromium.launch({headless:true, executablePath:process.env.CHROMIUM_PATH || undefined, args:['--no-sandbox']});
  const context = await browser.newContext({viewport:{width:390,height:844}});
  let sends = 0;
  let claims = 0;
  let eligible = false;
  let chain = 1313376900;
  let delaySequence = false;
  let sequenceEntered;
  let releaseSequence;
  const pendingSequence = () => new Promise(resolve => { releaseSequence = resolve; sequenceEntered?.(); });
  const errors = [];
  // Explicitly intercept all RPC and block any otherwise unintended remote request.
  await context.route('**/*', async route => {
    const req = route.request();
    if (req.url().startsWith(url + '/')) return route.continue();
    if (!req.url().startsWith('http://127.0.0.1:8545/')) return route.abort();
    const headers = {'access-control-allow-origin':'*','access-control-allow-methods':'GET,POST,OPTIONS','access-control-allow-headers':'content-type,x-api-key'};
    if (req.method() === 'OPTIONS') return route.fulfill({status:204,headers});
    let data = {};
    if (req.url().endsWith('/ubi/claim') && req.method() === 'POST') {
      const body = req.postDataJSON();
      assert.deepEqual(Object.keys(body), ['address']);
      assert.equal(req.headers()['x-nusa-signer'],body.address);
      assert.ok(req.headers()['x-nusa-signature'] || req.headers()['x-nusa-sig']);
      claims++;
      eligible = false;
      data = {success:true,transaction_hash:'0x'+'de'.repeat(32)};
    } else if (req.method() === 'POST') {
      const {id,method} = req.postDataJSON();
      let result = null;
      if (method === 'eth_chainId') result = '0x'+chain.toString(16);
      if (method === 'nusa_getBalance') result = '25000000000000';
      if (method === 'nusa_getSequence') { if (delaySequence) await pendingSequence(); result = 0; }
      if (method === 'nusa_getLatestBlock') result = {height:12};
      if (method === 'nusa_sendRawTx') { sends++; result='0x'+'ab'.repeat(32); }
      data = {jsonrpc:'2.0',id,result};
    } else if (req.url().includes('/ubi/status/')) data = {address:decodeURIComponent(req.url().split('/').pop()),verified:eligible,eligible_now:eligible};
    else if (req.url().endsWith('/ubi/pool')) data = {pool_balance:'90000000000000',claim_amount_preview:'5000000000000',claim_amount_locked_today:true};
    else if (req.url().includes('/token/balance/')) data = {balance:'0'};
    else if (req.url().includes('/health')) data = {ok:true};
    await route.fulfill({status:200,headers,contentType:'application/json',body:JSON.stringify(data)});
  });
  const page = await context.newPage();
  page.on('pageerror', e => errors.push(e.message));
  await page.goto(url);
  await page.waitForFunction(() => [...document.querySelectorAll('.wallet-overview img.token-logo')].length === 3 &&
    [...document.querySelectorAll('.wallet-overview img.token-logo')].every(img => img.complete && img.naturalWidth > 0));
  assert.deepEqual(await page.locator('.wallet-overview img.token-logo').evaluateAll(imgs => imgs.map(img => img.getAttribute('src'))), [
    'assets/tokens/ZRAX.svg', 'assets/tokens/ZRAXD.svg', 'assets/tokens/WZRAX.svg'
  ]);
  assert.equal(await page.locator('.native-hero img.token-logo').isVisible(), true);
  await page.locator('#quickCreateBtn').click();
  await page.locator('#walletPassword').fill('dummy-test-password-only');
  await page.locator('#modalConfirmWalletBtn').click();
  await page.locator('#mnemonicAck').waitFor();
  assert.equal(await page.locator('#modalCloseBtn').isDisabled(),true);
  await page.locator('#mnemonicAck').check();
  await page.locator('#mnemonicDoneBtn').click();
  await page.locator('#modalBackdrop').waitFor({state:'hidden'});
  await page.waitForFunction(() => document.querySelector('#balNusa')?.textContent === '25');
  assert.equal(await page.locator('#mnemonicWords').inputValue(),'');
  assert.equal(await page.locator('#quickCreateBtn').isVisible(),false);
  assert.equal(await page.locator('#claimUbiBtn').isDisabled(),true);
  eligible = true;
  await page.locator('#refreshAllBtn').click();
  await page.waitForFunction(() => !document.querySelector('#claimUbiBtn').disabled);
  page.once('dialog', async dialog => { assert.match(dialog.message(),/Ajukan klaim UBI/); await dialog.accept(); });
  await page.locator('#claimUbiBtn').click();
  await page.waitForFunction(() => document.querySelector('#ubiFaucetResult').textContent.includes('Klaim diajukan'));
  assert.equal(claims,1);
  assert.match(await page.locator('#ubiFaucetResult').innerText(), /Referensi internal: 0x(?:de){32}/);
  await page.waitForFunction(() => document.querySelector('#claimUbiBtn').disabled);

  assert.equal(await page.locator('#importBackupBtn').isVisible(),false);
  assert.equal(await page.locator('#receiveQrCanvas').isVisible(),true);
  const addr = (await page.locator('#receiveAddress').textContent()).trim();
  assert.match(addr,/^nusa1/);
  const stored = await page.evaluate(() => localStorage.getItem('nusa_web_keystore_v1'));
  const parsed = JSON.parse(stored);
  assert.equal(parsed.address,addr);
  if (await page.evaluate(() => document.documentElement.scrollWidth > innerWidth)) console.log(await page.evaluate(() => [...document.querySelectorAll('*')].map(e => ({id:e.id,cls:e.className,tag:e.tagName,right:e.getBoundingClientRect().right,width:e.getBoundingClientRect().width})).filter(e=>e.right>innerWidth+1&&e.width>0).slice(0,30)));
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth),false,'mobile overflow');
  if(process.env.WALLET_SCREENSHOT_DIR) {
    await page.evaluate(() => { document.querySelector('.network-caption').textContent = 'MOCK RPC · dummy balances only'; document.querySelector('#rpcStatusText').textContent = 'Mock RPC · dummy'; });
    await page.screenshot({path:path.join(process.env.WALLET_SCREENSHOT_DIR,'wallet-ubi-mobile.png')});
    await page.evaluate(() => scrollTo(0,0));
    await page.screenshot({path:path.join(process.env.WALLET_SCREENSHOT_DIR,'wallet-mobile.png')});
    await page.locator('.wallet-overview').screenshot({path:path.join(process.env.WALLET_SCREENSHOT_DIR,'wallet-portfolio-mobile.png')});
    await page.setViewportSize({width:1280,height:900});
    await page.evaluate(() => scrollTo(0,0));
    await page.screenshot({path:path.join(process.env.WALLET_SCREENSHOT_DIR,'wallet-desktop.png')});
  }
  await page.locator('#quickSwapBtn').click();
  assert.equal(await page.locator('#tab-swap').isVisible(),true);
  await page.locator('[data-pair="ZRAXD-USDC"]').click();
  assert.equal(await page.locator('#swapFromIcon').getAttribute('src'), 'assets/tokens/ZRAXD.svg');
  assert.equal(await page.locator('#swapToIcon').isVisible(), false);
  assert.equal(await page.locator('#swapToUsdc').isVisible(), true);
  await page.locator('#swapFlipBtn').click();
  assert.equal(await page.locator('#swapFromUsdc').isVisible(), true);
  assert.equal(await page.locator('#swapToIcon').getAttribute('src'), 'assets/tokens/ZRAXD.svg');
  await page.locator('[data-pair="ZRAX-ZRAXD"]').click();
  assert.equal(await page.locator('#swapFromIcon').getAttribute('src'), 'assets/tokens/ZRAX.svg');
  assert.equal(await page.locator('#swapToIcon').getAttribute('src'), 'assets/tokens/ZRAXD.svg');
  if (process.env.WALLET_SCREENSHOT_DIR) await page.locator('#tab-swap').screenshot({path:path.join(process.env.WALLET_SCREENSHOT_DIR,'wallet-swap.png')});
  await page.locator('[data-tab="wallet"]').click();
  await page.locator('#sendTo').fill(addr);
  await page.locator('#sendAmount').fill('1.25');
  page.once('dialog', async dialog => { assert.match(dialog.message(),/1\.25 ZRAX/); assert.ok(dialog.message().includes(addr)); assert.ok(dialog.message().includes('Chain ID 1313376900')); await dialog.dismiss(); });
  await page.locator('#sendTxSubmit').click();
  await page.waitForFunction(() => !document.querySelector('#sendTxSubmit').disabled);
  assert.equal(sends,0);
  page.once('dialog', async dialog => dialog.accept());
  await page.locator('#sendTxSubmit').click();
  await page.waitForFunction(() => document.querySelector('#sendTxResult').textContent.includes('belum finalized'));
  assert.equal(sends,1);
  // Lock while sequence is in flight: must not send using stale key or network.
  delaySequence = true;
  const entered = new Promise(resolve=>{sequenceEntered=resolve;});
  page.once('dialog', async dialog => dialog.accept());
  await page.locator('#sendTxSubmit').click();
  await entered;
  await page.locator('#walletToggleBtn').click();
  delaySequence = false;
  releaseSequence();
  await page.waitForFunction(() => document.querySelector('#sendTxResult').textContent.includes('berubah'));
  assert.equal(sends,1);
  await page.locator('#walletToggleBtn').click();
  await page.locator('#walletPassword').fill('wrong-password');
  await page.locator('#modalConfirmWalletBtn').click();
  await page.waitForFunction(() => !document.querySelector('#modalConfirmWalletBtn').disabled);
  assert.equal(await page.locator('#modalBackdrop').isVisible(),true);
  assert.equal(await page.locator('#walletPassword').inputValue(),'');
  page.once('dialog', async dialog => dialog.dismiss());
  await page.locator('#modalDeleteKeystoreBtn').click();
  assert.equal(await page.evaluate(()=>localStorage.getItem('nusa_web_keystore_v1')),stored);
  await page.locator('#walletPassword').fill('dummy-test-password-only');
  await page.locator('#modalCloseBtn').click();
  assert.equal(await page.locator('#walletPassword').inputValue(),'');
  assert.deepEqual(errors,[]);
  console.log('PASS: mobile layout, real QR canvas, protected create/import/reset, recovery acknowledgement, verified eligible signed UBI mock, review cancel, signed native mock RPC submission, in-flight lock abort, password clearing, navigation; no JS errors.');
} finally {
  await browser?.close();
  await new Promise(resolve=>server.close(resolve));
}
