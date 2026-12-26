// Optional real Chromium smoke test; all API data is synthetic.
// Set PLAYWRIGHT_MODULE/CHROMIUM_PATH if using an isolated browser toolchain.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import assert from 'node:assert/strict';
const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT_MODULE || 'playwright');
const assets = new Set(['index.html', 'app.js', 'styles.css']);
const server = createServer(async (req, res) => {
  const name = req.url === '/' ? 'index.html' : req.url.slice(1);
  if (!assets.has(name)) return res.writeHead(404).end();
  try {
    const mime = name.endsWith('.js') ? 'text/javascript' : name.endsWith('.css') ? 'text/css' : 'text/html';
    res.writeHead(200, { 'Content-Type': mime });
    res.end(await readFile(new URL(name, import.meta.url)));
  } catch { res.writeHead(500).end(); }
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const base = `http://127.0.0.1:${server.address().port}`;
let browser;
try {
  browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_PATH || undefined });
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const errors = [];
  await ctx.route('**/*', async route => {
    const url = new URL(route.request().url());
    const p = url.pathname;
    if (url.origin === base && ['/', '/app.js', '/styles.css'].includes(p)) return route.continue();
    if (!['127.0.0.1', 'localhost'].includes(url.hostname)) return route.abort();
    let body, status = 200;
    const headers = { 'access-control-allow-origin': '*' };
    if (p.endsWith('/api/status')) body = { tip_height: 12, stale: true };
    else if (p.endsWith('/api/blocks')) body = { blocks: [] };
    else if (p.endsWith('/api/supply') || p === '/supply') {
      body = { circulating_supply: '5000000000000', total_minted: '5000000000000', total_burned: '0', ubi_pool_balance: '9000000000000' };
    } else if (p.endsWith('/ubi/pool')) {
      body = { pool_balance: '9000000000000', claim_amount_preview: '1000000000000', claim_amount_locked_today: true,
        can_fund_claims: 9, verified_accounts: 2, total_distributed: '1000000000000' };
    } else if (p.endsWith('/api/validators') || p === '/p2p/status') body = { enabled: false };
    else if (p.endsWith('/api/modules/bridge')) {
      // Raw JSON integer exceeds JS's safe numeric range; UI must preserve it.
      return route.fulfill({ status, headers, contentType: 'application/json',
        body: '{"amount":123456789012345678901,"withdrawal_status":"pending"}' });
    } else if (p.endsWith('/api/modules/dex')) { status = 503; body = { error: 'offline' }; }
    else { status = 404; body = { error: 'mock not found' }; }
    return route.fulfill({ status, headers, contentType: 'application/json', body: JSON.stringify(body) });
  });
  const page = await ctx.newPage();
  page.on('pageerror', error => errors.push(error.message));
  await page.goto(base);
  await page.waitForFunction(() => document.querySelector('#networkBadgeLabel')?.textContent.includes('stale'));
  assert.match(await page.locator('#connectionBannerText').innerText(), /stale/);
  await page.locator('[data-tab=tokenomics]').click();
  assert.match(await page.locator('#tokUbiDaily').innerText(), /1 ZRAX.*locked today/);
  await page.locator('[data-tab=ecosystem]').click();
  await page.getByRole('button', { name: 'Bridge', exact: true }).click();
  await page.waitForFunction(() => document.querySelector('#ecosystemData')?.textContent.includes('123456789012345678901'));
  assert.match(await page.locator('#ecosystemData').innerText(), /pending/);
  await page.getByRole('button', { name: 'DEX pools', exact: true }).click();
  await page.waitForFunction(() => document.querySelector('#ecosystemData')?.textContent.includes('No values inferred'));
  assert.deepEqual(errors, []);
  console.log('PASS explorer browser: stale status, exact locked UBI preview, lossless bridge JSON, unavailable module, no JS errors');
} finally {
  await browser?.close();
  await new Promise(resolve => server.close(resolve));
}
