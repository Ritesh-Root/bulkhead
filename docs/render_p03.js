const { chromium } = require('playwright');
const EXEC = '/home/ritesh/.cache/ms-playwright/chromium-1255/chrome-linux64/chrome';
const path = '/home/ritesh/hackathon_pipeline/projects/bulkhead/docs/';

(async () => {
  const browser = await chromium.launch({ executablePath: EXEC, headless: true });
  const page = await browser.newPage({ viewport: { width: 1600, height: 900 }, deviceScaleFactor: 2 });
  await page.goto('file://' + path + 'protocol03-deck.html', { waitUntil: 'networkidle' });

  const n = await page.locator('.slide').count();
  console.log('slides:', n);

  // Verify no slide overflows its 900px box (overflow would clip content in PDF)
  const report = await page.evaluate(() => [...document.querySelectorAll('.slide')].map((s, i) => ({
    i: i + 1,
    h: s.scrollHeight,
    w: s.scrollWidth,
    over_h: s.scrollHeight > 900,
    over_w: s.scrollWidth > 1600,
  })));
  console.log('overflow check:', JSON.stringify(report));

  await page.pdf({
    path: path + 'Bulkhead-Protocol03.pdf',
    width: '1600px', height: '900px',
    printBackground: true, margin: { top: 0, right: 0, bottom: 0, left: 0 },
  });

  // per-slide PNGs for visual QA
  for (let i = 0; i < n; i++) {
    await page.locator('.slide').nth(i).screenshot({ path: `${path}slide-${i + 1}.png` });
  }
  await browser.close();
  console.log('done');
})();
