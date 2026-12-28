// Saves Kibana screenshots to docs/screenshots. Needs: npm install --no-save playwright
const { chromium } = require('playwright');

const kibana = 'http://localhost:5601';
const query = 'FROM logs-zeek.* | STATS events = COUNT(*) BY data_stream.dataset, labels.capture';
const pages = {
  ingest: `/app/discover#/?_g=(time:(from:now-3d,to:now))&_a=(dataSource:(type:esql),query:(esql:'${encodeURIComponent(query)}'))`,
  rules: '/app/security/rules/management',
  alerts: '/app/security/alerts',
};

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1600, height: 1250 } });
  await page.goto(kibana + '/login');
  await page.fill('[data-test-subj=loginUsername]', 'elastic');
  await page.fill('[data-test-subj=loginPassword]', process.env.ELASTIC_PASSWORD);
  await page.click('[data-test-subj=loginSubmit]');
  await page.waitForURL(url => !url.pathname.startsWith('/login'));
  for (const [name, path] of Object.entries(pages)) {
    await page.goto(kibana + path);
    await page.waitForTimeout(25000);
    for (const popup of ['Dismiss', 'Got it']) {
      const button = page.getByRole('button', { name: popup, exact: true }).first();
      if (await button.isVisible()) await button.click();
    }
    await page.waitForTimeout(3000);
    await page.screenshot({ path: `docs/screenshots/${name}.png` });
    console.log(name);
  }
  await browser.close();
})();
