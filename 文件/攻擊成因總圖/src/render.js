const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const src = process.argv[2];
const outBase = process.argv[3];
const code = fs.readFileSync(src, 'utf8');

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ deviceScaleFactor: 2 });
  const errs = [];
  page.on('console', m => { if (m.type() === 'error') errs.push(m.text()); });
  page.on('pageerror', e => errs.push('pageerror: ' + e.message));

  await page.setContent(`<!DOCTYPE html><html><head><meta charset="utf-8">
  <style>
    html,body{margin:0;padding:0;background:#ffffff;}
    #wrap{display:inline-block;padding:28px;background:#ffffff;}
    *{font-family:"WenQuanYi Zen Hei","Noto Sans CJK TC",sans-serif !important;}
  </style></head><body><div id="wrap"><div id="out"></div></div></body></html>`);
  await page.addScriptTag({ path: './node_modules/mermaid/dist/mermaid.min.js' });

  const res = await page.evaluate(async (graph) => {
    try {
      window.mermaid.initialize({
        startOnLoad: false,
        securityLevel: 'loose',
        theme: 'base',
        fontFamily: '"WenQuanYi Zen Hei", sans-serif',
        themeVariables: { fontSize: '15px', primaryColor: '#ffffff', lineColor: '#475569' },
        flowchart: { htmlLabels: true, curve: 'basis', nodeSpacing: 40, rankSpacing: 130, padding: 14, wrappingWidth: 460 }
      });
      const { svg } = await window.mermaid.render('g0', graph);
      document.getElementById('out').innerHTML = svg;
      const el = document.querySelector('#out svg');
      el.removeAttribute('height'); el.removeAttribute('width');
      const vb = el.getAttribute('viewBox').split(/[\s,]+/).map(Number);
      el.style.width = vb[2] + 'px'; el.style.height = vb[3] + 'px';
      return { ok: true, w: vb[2], h: vb[3] };
    } catch (e) { return { ok: false, err: String(e && e.message || e) }; }
  }, code);

  if (!res.ok) {
    console.log('RENDER FAILED: ' + res.err);
    if (errs.length) console.log('console: ' + errs.slice(0, 5).join(' | '));
    await browser.close();
    process.exit(1);
  }

  const svg = await page.evaluate(() => document.querySelector('#out svg').outerHTML);
  fs.writeFileSync(outBase + '.svg', svg);
  await page.locator('#wrap').screenshot({ path: outBase + '.png' });
  console.log(`OK  ${path.basename(outBase)}  viewBox=${Math.round(res.w)}x${Math.round(res.h)}`);
  if (errs.length) console.log('(console errors: ' + errs.slice(0, 3).join(' | ') + ')');
  await browser.close();
})();
