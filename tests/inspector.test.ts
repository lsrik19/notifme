import assert from 'node:assert/strict';
import test from 'node:test';
import { buildPreviewHtml, extractValue, resolveJsonPath } from '../src/inspector.js';
import { validateOutboundUrl } from '../src/security.js';

const sampleHtml = `
<!doctype html>
<html>
  <head><title>Store</title><script>alert('xss')</script></head>
  <body>
    <div class="product">
      <span id="price" data-cents="2499">$24.99</span>
      <span class="badge">In Stock</span>
      <ul class="items"><li>A</li><li>B</li><li>C</li></ul>
    </div>
  </body>
</html>
`;

test('extractValue handles css_text, css_attr, css_count, and full_text', () => {
  const textRes = extractValue(sampleHtml, 'text/html', {
    extractMode: 'css_text',
    selector: '#price',
    transform: 'number',
  });
  assert.equal(textRes.value, '24.99');
  assert.equal(textRes.exists, true);

  const attrRes = extractValue(sampleHtml, 'text/html', {
    extractMode: 'css_attr',
    selector: '#price',
    attrName: 'data-cents',
    transform: 'trim',
  });
  assert.equal(attrRes.value, '2499');

  const countRes = extractValue(sampleHtml, 'text/html', {
    extractMode: 'css_count',
    selector: '.items li',
    transform: 'none',
  });
  assert.equal(countRes.value, '3');
  assert.equal(countRes.matchCount, 3);
});

test('extractValue and resolveJsonPath handle nested JSON arrays and keys', () => {
  const jsonBody = JSON.stringify({
    data: {
      items: [{ name: 'Widget', price: 19.5, available: true }],
    },
  });
  assert.equal(resolveJsonPath(JSON.parse(jsonBody), 'data.items[0].price'), 19.5);

  const res = extractValue(jsonBody, 'application/json', {
    extractMode: 'json_path',
    selector: 'data.items[0].available',
    transform: 'trim',
  });
  assert.equal(res.value, 'true');
  assert.equal(res.exists, true);
});

test('buildPreviewHtml strips page scripts and injects base + smart selector picker script', () => {
  const preview = buildPreviewHtml(sampleHtml, 'https://example.com/product');
  assert.equal(preview.includes("alert('xss')"), false);
  assert.equal(preview.includes('<base href="https://example.com/product"'), true);
  assert.equal(preview.includes('notifme-element-selected'), true);
  assert.equal(preview.includes('STABLE_ATTRS'), true);
  assert.equal(preview.includes('isStableId'), true);
});

test('extractValue supports css_all_text, Cheerio :contains, and script_json (ld+json / __NEXT_DATA__)', () => {
  const complexHtml = `
    <html>
      <head>
        <script type="application/ld+json">
          {"@type":"Product","offers":{"availability":"https://schema.org/InStock","price":1499}}
        </script>
        <script id="__NEXT_DATA__" type="application/json">
          {"props":{"pageProps":{"product":{"stock":7}}}}
        </script>
      </head>
      <body>
        <div class="sizes">
          <button disabled>XS</button>
          <button>S</button>
          <button>M</button>
        </div>
      </body>
    </html>
  `;

  const allText = extractValue(complexHtml, 'text/html', {
    extractMode: 'css_all_text',
    selector: '.sizes button:not([disabled])',
    transform: 'trim',
  });
  assert.equal(allText.value, 'S | M');
  assert.equal(allText.matchCount, 2);

  const containsText = extractValue(complexHtml, 'text/html', {
    extractMode: 'css_text',
    selector: '.sizes button:contains("S"):not([disabled])',
    transform: 'trim',
  });
  assert.equal(containsText.value, 'S');

  const ldJson = extractValue(complexHtml, 'text/html', {
    extractMode: 'script_json',
    selector: 'offers.availability',
    transform: 'trim',
  });
  assert.equal(ldJson.value, 'https://schema.org/InStock');

  const nextData = extractValue(complexHtml, 'text/html', {
    extractMode: 'script_json',
    selector: 'script#__NEXT_DATA__ :: props.pageProps.product.stock',
    transform: 'number',
  });
  assert.equal(nextData.value, '7');
});

test('validateOutboundUrl blocks private IPs and localhost when allowPrivateNetworks is false', async () => {
  await assert.rejects(() => validateOutboundUrl('http://127.0.0.1:3000/secret', false));
  await assert.rejects(() => validateOutboundUrl('http://169.254.169.254/latest/meta-data', false));
  await assert.rejects(() => validateOutboundUrl('http://10.0.0.5/admin', false));
  await assert.rejects(() => validateOutboundUrl('http://localhost:8080', false));
  await assert.rejects(() => validateOutboundUrl('file:///etc/passwd', false));

  const allowed = await validateOutboundUrl('http://127.0.0.1:8080/test', true);
  assert.equal(allowed.hostname, '127.0.0.1');
});
