const { chromium } = require('playwright');
const EXEC = '/home/ritesh/.cache/ms-playwright/chromium-1255/chrome-linux64/chrome';

(async () => {
  const browser = await chromium.launch({ executablePath: EXEC, headless: true });
  const page = await browser.newPage({ viewport: { width: 1200, height: 1400 } });
  const errs = [];
  page.on('console', m => { if (m.type() === 'error') errs.push(m.text().slice(0, 200)); });
  page.on('pageerror', e => errs.push('PAGEERROR: ' + e.message.slice(0, 200)));

  await page.goto('http://127.0.0.1:8765/', { waitUntil: 'networkidle', timeout: 30000 });
  console.log('TITLE:', await page.title());
  console.log('H1:', (await page.locator('h1').innerText()).replace(/\n/g, ' '));
  console.log('panels hidden before run:', await page.locator('#panels').isHidden());

  await page.locator('#run').click();
  await page.waitForSelector('#panels', { state: 'visible', timeout: 30000 });
  await page.waitForTimeout(1500);

  console.log('verdict:', (await page.locator('#verdict').innerText()).replace(/\n/g, ' | '));
  console.log('status:', await page.locator('#status').innerText());
  const bars = await page.evaluate(() => [...document.querySelectorAll('#base-bars .bar-row')].map(r => r.innerText.replace(/\n/g,' ')));
  console.log('baseline bars:', JSON.stringify(bars));
  const bars2 = await page.evaluate(() => [...document.querySelectorAll('#hard-bars .bar-row')].map(r => r.innerText.replace(/\n/g,' ')));
  console.log('bulkhead bars:', JSON.stringify(bars2));
  const findings = await page.evaluate(() => [...document.querySelectorAll('#findings li')].map(l => l.innerText.slice(0, 130)));
  console.log('findings count:', findings.length);
  findings.forEach(f => console.log('  -', f));
  console.log('CONSOLE ERRORS:', errs.length ? errs : 'none');
  await page.screenshot({ path: '/home/ritesh/hackathon_pipeline/projects/bulkhead/docs/console.png', fullPage: true });
  await browser.close();
})();
