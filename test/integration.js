/**
 * End-to-End HTTP Integration Tests for Veltrix Gateway
 */

const http = require('http');
const handler = require('../src/app');
const cache = require('../src/cache');

function makeRequest(port, method, path, headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const opts = {
      hostname: '127.0.0.1',
      port,
      path,
      method,
      headers: { ...headers }
    };
    if (body) {
      opts.headers['Content-Type'] = 'application/json';
      opts.headers['Content-Length'] = Buffer.byteLength(body);
    }
    const req = http.request(opts, (res) => {
      let raw = '';
      res.on('data', (c) => (raw += c));
      res.on('end', () => {
        let parsed = null;
        try { parsed = JSON.parse(raw); } catch { parsed = raw; }
        resolve({ statusCode: res.statusCode, headers: res.headers, body: parsed });
      });
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function runIntegrationTests() {
  console.log('\n▶ [Integration] Running End-to-End HTTP Server Tests...');
  const server = http.createServer(handler);

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;

  let passed = 0;
  let total = 0;

  function assert(testName, condition, details = '') {
    total++;
    if (condition) {
      passed++;
      console.log(`  ✓ PASS [HTTP-${total}] ${testName}`);
    } else {
      console.error(`  ✗ FAIL [HTTP-${total}] ${testName}`, details);
    }
  }

  try {
    // 1. CORS Preflight
    const optRes = await makeRequest(port, 'OPTIONS', '/v1/chat/completions');
    assert('CORS OPTIONS preflight returns 204 with wildcard origin',
      optRes.statusCode === 204 && optRes.headers['access-control-allow-origin'] === '*');

    // 2. Health Check /health
    const healthRes = await makeRequest(port, 'GET', '/health');
    assert('GET /health returns 200 with service info',
      healthRes.statusCode === 200 && healthRes.body?.status === 'ok');

    // 3. Health Check /api/health has CORS
    const apiHealthRes = await makeRequest(port, 'GET', '/api/health');
    assert('GET /api/health includes CORS headers',
      apiHealthRes.headers['access-control-allow-origin'] === '*');

    // 4. Missing Auth Header on Gateway
    const noAuthRes = await makeRequest(port, 'POST', '/v1/chat/completions', {}, JSON.stringify({ prompt: 'Hello' }));
    assert('POST /v1/chat/completions without auth returns 401',
      noAuthRes.statusCode === 401 && noAuthRes.body?.error);

    // 5. Invalid Key on Gateway
    const badKeyRes = await makeRequest(port, 'POST', '/v1/chat/completions', {
      'Authorization': 'Bearer vlx_live_invalidkey1234567890'
    }, JSON.stringify({ prompt: 'Hello' }));
    assert('POST /v1/chat/completions with unknown key returns 401',
      badKeyRes.statusCode === 401 && badKeyRes.body?.error);

    // 6. Body limit rejection (>1MB)
    const largePayload = JSON.stringify({ prompt: 'A'.repeat(1048577) });
    const largeRes = await makeRequest(port, 'POST', '/v1/chat/completions', {
      'Authorization': 'Bearer vlx_live_test'
    }, largePayload);
    assert('Payload > 1MB returns 400 or 500 error cleanly without crash',
      largeRes.statusCode >= 400);

  } finally {
    await new Promise((resolve) => server.close(resolve));
  }

  console.log(`\n  HTTP Integration Result: ${passed}/${total} passed.\n`);
  if (passed !== total) process.exit(1);
}

module.exports = { runIntegrationTests };

if (require.main === module) {
  runIntegrationTests().catch((e) => {
    console.error('Integration test failed:', e);
    process.exit(1);
  });
}
