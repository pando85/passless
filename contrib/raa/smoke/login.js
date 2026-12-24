'use strict';
// The user logs in at the identity provider, in a headless browser of the container of pc.Dockerfile:
//
//   node login.js URL USER PASSWORD   prints the text of the page that the login ends at

const { chromium } = require('/opt/raa/node_modules/playwright-core');

const [url, user, password] = process.argv.slice(2);

async function main() {
  const browser = await chromium.launch({ executablePath: '/usr/local/bin/chromium' });
  const page = await (await browser.newContext({ ignoreHTTPSErrors: true })).newPage();
  page.setDefaultTimeout(20000);
  await page.goto(url);
  const press = () => page.locator('button[type=submit], input[type=submit]').first().click();
  // Kanidm asks for the name first, Keycloak for both at once.
  await page.locator('input[name=username]').fill(user);
  if (!await page.locator('input[type=password]').isVisible()) await press();
  await page.locator('input[type=password]').fill(password);
  await press();
  // Kanidm asks once whether the client may know the user.
  const consent = page.locator('form[action*=consent] button[type=submit]');
  await Promise.race([page.waitForURL('http://127.0.0.1:*/**'), consent.waitFor().then(() => consent.click(), () => {})]);
  await page.waitForURL('http://127.0.0.1:*/**');
  console.log(await page.locator('body').innerText());
  await browser.close();
}

main().catch(err => { console.error(err.message); process.exit(1); });
