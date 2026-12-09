const fs = require('fs');
const path = require('path');
const assert = require('node:assert/strict');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

(async () => {
  const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_PATH || chromium.executablePath() });
  try {
    const page = await browser.newPage({viewport:{width:1440,height:1000}});
    const errors = [];
    page.on('pageerror', error => errors.push(String(error)));
    await page.route('**/*', route => route.fulfill({status:403,contentType:'application/json',body:'{}'}));
    const html = fs.readFileSync(path.resolve('software.html'),'utf8');
    const data = JSON.parse(fs.readFileSync(path.resolve('software_artifacts.generated.json'),'utf8'));
    const expected = data.some(a => Number(a.cached.downloads)>0) ? 'downloads' : 'stars';
    await page.setContent(html);
    await page.waitForTimeout(500);
    const button = key => page.locator('#artifact-tools button[data-sort-key="'+key+'"]');
    assert.equal(await button(expected).getAttribute('aria-pressed'),'true');
    assert.equal(await page.locator('#artifact-tools tbody tr').count(),data.length);
    const footerText = await page.locator('#artifact-tools tfoot').innerText();
    for (const badge of ['Available','Functional','Reusable','Reproduced','Replicated']) {
      assert.ok(footerText.includes(badge+': '+data.filter(art=>art.badges.includes(badge)).length));
    }
    // API failures must not erase the rendered snapshot.
    for (const art of data) {
      for (const key of ['stars','downloads']) {
        assert.equal(await page.locator('[data-artifact-id="'+art.id+'"] [data-stat="'+key+'"]').innerText(),String(art.cached[key]));
      }
    }
    await button('stars').click();
    if (expected === 'stars') await button('stars').click();
    const values = await page.locator('#artifact-tools tbody [data-stat="stars"]').allTextContents();
    const known = values.map(Number).filter(Number.isFinite);
    assert.deepEqual(known,[...known].sort((a,b)=>b-a));
    assert.equal(await button('stars').getAttribute('aria-pressed'),'true');
    fs.mkdirSync('outputs/artifact-page',{recursive:true});
    for (const [name,width,height] of [['desktop',1440,1000],['mobile',390,844]]) {
      await page.setViewportSize({width,height});
      await page.locator('#artifact-tools').evaluate(el=>window.scrollTo(0,el.offsetTop));
      await page.screenshot({path:'outputs/artifact-page/'+name+'.png'});
      assert.ok(await page.locator('#artifact-tools h2').isVisible());
      const text = await page.locator('#artifact-tools tbody tr').first().innerText();
      assert.ok(text.length > 30);
    }
    const sample = structuredClone(data.find(art => art.sources.some(s => s.kind==='github') && art.sources.some(s => s.kind==='zenodo')));
    assert.ok(sample);
    sample.sources = sample.sources.filter(s => ['github','zenodo'].includes(s.kind)).slice(0,2);
    sample.sources.push({kind:'other', identifier:'retained-host', url:'https://example.test/archive', cached:{downloads:7,views:11}});
    const freshPage = await browser.newPage();
    await freshPage.route('**/*', route => {
      const url=route.request().url();
      let response;
      if (url.includes('zenodo.org/api/records/')) response={stats:{views:100,downloads:20}};
      else if (url.includes('/releases?')) response=[{assets:[{download_count:3}]}];
      else if (url.includes('/pulls?')) response=[{},{}];
      else response={stargazers_count:123,forks_count:9,subscribers_count:4,open_issues_count:5};
      return route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(response)});
    });
    await freshPage.setContent(html.replace(/window\.LAB_ARTIFACTS = .*?;<\/script>/, 'window.LAB_ARTIFACTS = '+JSON.stringify([sample])+';</script>'));
    const cell = key => freshPage.locator('[data-artifact-id="'+sample.id+'"] [data-stat="'+key+'"]');
    await freshPage.waitForFunction(id => document.querySelector('[data-artifact-id="'+id+'"] [data-stat="stars"]').textContent==='123',sample.id);
    assert.equal(await cell('downloads').innerText(),'30');
    assert.equal(await cell('views').innerText(),'111');
    assert.equal(await cell('open_issues').innerText(),'3');
    await freshPage.close();
    assert.deepEqual(errors,[]);
    console.log('Browser checks passed: '+data.length+' rows, default sort, stars sort, failed-API snapshot retention, successful per-source refresh totals, desktop/mobile screenshots.');
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode=1; });
