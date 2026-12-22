'use strict';
// Security and protocol invariants for asset registration, SSRF protection,
// confirmed chain bindings, reserved canonical tickers, and BIP340 / ECDSA
// succession.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const dns = require('node:dns');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');
const { spawn, execFileSync } = require('node:child_process');

const registry = require('../server');
const ops = require('../operators');
const { mul, G, N, bytes32, int, taggedHash } = require('../contracts');
const { schnorrSign } = require('../tools/sign-succession');

const ROOT = path.join(__dirname, '..');
const ADMIN = 'test-admin-token';
const TESTNET_GENESIS = 'ddd11d54c87a2bd94400fd31ce05d8e1110bb4b78e7103f738342086fc4ea92e';

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

function compressedPubkey(publicKey) {
  const jwk = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');
  return Buffer.concat([Buffer.from([y[y.length - 1] % 2 ? 3 : 2]), x]).toString('hex');
}

function xonlyPair(label) {
  const sec = crypto.createHash('sha256').update(label).digest();
  const pt = mul(BigInt('0x' + sec.toString('hex')), G);
  return { sec, pub: bytes32(pt[0]).toString('hex') };
}

function signOperator(seckeyHex, record) {
  const d0 = BigInt('0x' + seckeyHex);
  const Pt = mul(d0, G);
  const d = Pt[1] % 2n === 0n ? d0 : N - d0;
  const px = bytes32(Pt[0]);
  const msg = ops.recordDigest(record);
  const t = bytes32(d ^ int(taggedHash('BIP0340/aux', Buffer.alloc(32))));
  const k0 = int(taggedHash('BIP0340/nonce', Buffer.concat([t, px, msg]))) % N;
  const R = mul(k0, G);
  const k = R[1] % 2n === 0n ? k0 : N - k0;
  const e = int(taggedHash('BIP0340/challenge', Buffer.concat([bytes32(R[0]), px, msg]))) % N;
  return {
    pub: px.toString('hex'),
    sig: Buffer.concat([bytes32(R[0]), bytes32((k + e * d) % N)]).toString('hex'),
  };
}

async function startRegistry(t, env = {}) {
  const db = fs.mkdtempSync(path.join(os.tmpdir(), 'registry-sec-'));
  t.after(() => fs.rmSync(db, { recursive: true, force: true }));
  const port = await freePort();
  const base = Object.fromEntries(
    Object.entries(process.env).filter(
      ([k]) =>
        ![
          'PORT',
          'DB_DIR',
          'SEED_FILE',
          'SEQ_ELECTRS_URL',
          'REQUIRE_DOMAIN_PROOF',
          'ADMIN_TOKEN',
          'SEQC',
          'REQUIRE_COMPILE',
          'CONTRACTS_CHAIN',
          'OPERATORS_LOCAL',
          'OPERATOR_CHECK_MS',
          'RESERVED_TICKERS',
        ].includes(k)
    )
  );
  const child = spawn(process.execPath, [path.join(ROOT, 'server.js')], {
    env: {
      ...base,
      PORT: String(port),
      DB_DIR: db,
      SEED_FILE: path.join(db, 'no-seed.json'),
      REQUIRE_DOMAIN_PROOF: '0',
      ADMIN_TOKEN: ADMIN,
      SEQ_ELECTRS_URL: 'http://127.0.0.1:9',
      REQUIRE_COMPILE: '0',
      OPERATOR_CHECK_MS: '0',
      ...env,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(() => child.kill());
  let stderr = '';
  child.stderr.on('data', d => { stderr += d; });
  await new Promise((resolve, reject) => {
    child.stdout.on('data', d => { if (String(d).includes(`on :${port}`)) resolve(); });
    child.once('exit', code => reject(new Error(`registry exited ${code}: ${stderr}`)));
  });
  const url = `http://127.0.0.1:${port}`;
  const call = async (method, p, body, admin = false) => {
    const r = await fetch(url + p, {
      method,
      headers: {
        'content-type': 'application/json',
        ...(admin ? { authorization: `Bearer ${ADMIN}` } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: r.status, body: await r.json() };
  };
  return {
    url,
    db,
    get: p => call('GET', p),
    post: (p, b, admin) => call('POST', p, b, admin),
  };
}

// ---------- 1. SSRF IPv4/IPv6 blocklist, DNS pinning, redirect & port guards ----------

test('isBlockedIp blocks all non-public IPv4 and IPv6 ranges while allowing global unicast', () => {
  const blocked = [
    // IPv4 unspecified, loopback, RFC1918, CGNAT, link-local / cloud metadata
    '0.0.0.0', '0.255.255.255',
    '10.0.0.0', '10.255.255.255',
    '100.64.0.0', '100.96.1.2', '100.127.255.255',
    '127.0.0.1', '127.255.255.254',
    '169.254.0.1', '169.254.169.254', '169.254.255.255',
    '172.16.0.0', '172.24.10.5', '172.31.255.255',
    '192.168.0.0', '192.168.255.255',
    // IPv4 protocol assignments, documentation, 6to4 anycast, benchmarking, multicast, reserved
    '192.0.0.1', '192.0.0.255',
    '192.0.2.1', '192.88.99.1',
    '198.18.0.1', '198.19.255.255',
    '198.51.100.1', '203.0.113.1',
    '224.0.0.1', '239.255.255.255',
    '240.0.0.1', '255.255.255.255',
    // IPv6 loopback & unspecified
    '::', '::1', '[::1]', '0:0:0:0:0:0:0:1',
    // IPv6 deprecated IPv4-compatible ::/96
    '::127.0.0.1', '::10.0.0.1', '::7f00:1', '::0.0.0.1', '::8.8.8.8',
    // IPv6 IPv4-mapped ::ffff:0:0/96 and SIIT ::ffff:0:0:0/96
    '::ffff:127.0.0.1', '::ffff:169.254.169.254', '::ffff:7f00:1',
    '0:0:0:0:0:ffff:10.0.0.1', '::ffff:8.8.8.8', '::ffff:0:127.0.0.1',
    // IPv6 NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
    '64:ff9b::127.0.0.1', '64:ff9b::7f00:1', '64:ff9b::8.8.8.8',
    '64:ff9b:1::1', '64:ff9b:1:ffff::1',
    // IPv6 discard, Teredo 2001::/32, benchmarking 2001:2::/48, ORCHID, documentation
    '100::1',
    '2001::1', '2001:0000:4136:e378:8000:63bf:3fff:fdd2',
    '2001:2::1', '2001:10::1', '2001:20::1', '2001:1ff:ffff::1',
    '2001:db8::1', '2001:db8:ffff::1',
    '3fff::1', '3fff:fff::1',
    // IPv6 6to4 2002::/16
    '2002::1', '2002:7f00:1::', '2002:a9fe:a9fe::', '2002:5db8:d822::1',
    // IPv6 SRv6, ULA fc00::/7, full link-local fe80::/10 (fe80..febf), site-local, multicast
    '5f00::1',
    'fc00::1', 'fd00::1', 'fdff:ffff::1',
    'fe80::1', 'fe8f::1', 'fe90::1', 'fea0::1', 'feb0::1',
    'febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'FE9A::1',
    'fec0::1', 'feff::1',
    'ff00::1', 'ff02::1', 'ffff::1',
    // IPv6 unassigned non-global-unicast blocks & scoped zone indices & invalid strings
    '0400::1', '4000::1', '8000::1', 'e000::1',
    'fe80::1%eth0', '2606:4700:4700::1111%eth0',
    '', 'example.com', '127.0.0.1:8080', null, undefined,
  ];
  for (const ip of blocked) {
    assert.equal(registry.isBlockedIp(ip), true, `expected ${ip} to be blocked`);
  }

  const allowed = [
    '1.1.1.1', '8.8.8.8', '93.184.216.34',
    '100.63.255.255', '100.128.0.1',
    '172.15.255.255', '172.32.0.1',
    '192.0.1.1', '192.88.98.255', '192.88.100.1',
    '198.17.255.255', '198.20.0.1', '223.255.255.254',
    '2001:200::1', '2001:4860:4860::8888',
    '2606:4700:4700::1111', '[2606:4700:4700::1111]',
    '2606:2800:220:1:248:1893:25c8:1946',
    '2a00:1450:4001:81a::200e', '3ffe:ffff::1',
  ];
  for (const ip of allowed) {
    assert.equal(registry.isBlockedIp(ip), false, `expected ${ip} to be allowed`);
  }
});

test('assertPublicHost rejects mixed public/private DNS responses and bracketed private IPv6 literals', async t => {
  await assert.rejects(() => registry.assertPublicHost('[::1]'), /non-public address/);
  await assert.rejects(() => registry.assertPublicHost('[fe90::1]'), /non-public address/);
  await assert.rejects(() => registry.assertPublicHost('[64:ff9b::127.0.0.1]'), /non-public address/);
  assert.deepEqual(await registry.assertPublicHost('[2606:4700:4700::1111]'), [
    { address: '2606:4700:4700::1111', family: 6 },
  ]);

  const origLookup = dns.lookup;
  t.after(() => { dns.lookup = origLookup; });

  dns.lookup = (_host, _opts, cb) => cb(null, [
    { address: '93.184.216.34', family: 4 },
    { address: 'fe95::1', family: 6 },
  ]);
  await assert.rejects(() => registry.assertPublicHost('dual.example.test'), /non-public address/);

  dns.lookup = (_host, _opts, cb) => cb(null, [
    { address: '93.184.216.34', family: 4 },
    { address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 },
  ]);
  const pinned = await registry.assertPublicHost('public.example.test');
  assert.deepEqual(pinned, [
    { address: '93.184.216.34', family: 4 },
    { address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 },
  ]);
});

test('fetchUrl pins resolved IP against DNS rebinding, preserves TLS SNI and Host, refuses redirects, and enforces https:443', async t => {
  // Reject non-https, credentials, non-public literals, and non-standard ports before DNS or TCP.
  await assert.rejects(() => registry.fetchUrl('http://example.com/.well-known/proof'), /non-https/);
  await assert.rejects(() => registry.fetchUrl('https://user:pass@example.com/.well-known/proof'), /credentials/);
  await assert.rejects(() => registry.fetchUrl('https://[::ffff:127.0.0.1]/.well-known/proof'), /non-public address/);
  await assert.rejects(() => registry.fetchUrl('https://[fe90::1]/.well-known/proof'), /non-public address/);
  await assert.rejects(() => registry.fetchUrl('https://example.com:8443/.well-known/proof'), /non-standard port/);
  await assert.rejects(() => registry.fetchUrl('https://[2606:4700:4700::1111]:8443/v1/info'), /non-standard port/);

  // Ephemeral EC TLS certificate generated in tmpdir at runtime (no key committed).
  const certDir = fs.mkdtempSync(path.join(os.tmpdir(), 'registry-tls-'));
  t.after(() => fs.rmSync(certDir, { recursive: true, force: true }));
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
    '-nodes', '-keyout', path.join(certDir, 'key.pem'), '-out', path.join(certDir, 'cert.pem'),
    '-days', '1', '-subj', '/CN=rebind.example.test',
    '-addext', 'subjectAltName=DNS:rebind.example.test',
  ], { stdio: 'ignore' });
  const key = fs.readFileSync(path.join(certDir, 'key.pem'));
  const cert = fs.readFileSync(path.join(certDir, 'cert.pem'));

  let serverHits = 0;
  const tlsServer = https.createServer({ key, cert }, (req, res) => {
    serverHits++;
    if (req.url === '/redirect') {
      res.writeHead(302, { location: 'http://127.0.0.1:1/internal' });
      return res.end('redirecting');
    }
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end(`host=${req.headers.host};sni=${req.socket.servername}`);
  });
  await new Promise(resolve => tlsServer.listen(0, '127.0.0.1', resolve));
  t.after(() => tlsServer.close());
  const localPort = tlsServer.address().port;

  // Simulate TTL=0 DNS rebinding: first lookup returns public IP 93.184.216.34;
  // any second lookup would return 127.0.0.1.
  const origLookup = dns.lookup;
  const origTlsConnect = tls.connect;
  t.after(() => {
    dns.lookup = origLookup;
    tls.connect = origTlsConnect;
  });

  let dnsCalls = 0;
  dns.lookup = (_host, _opts, cb) => {
    dnsCalls++;
    if (dnsCalls === 1) return cb(null, [{ address: '93.184.216.34', family: 4 }]);
    return cb(null, [{ address: '127.0.0.1', family: 4 }]);
  };

  const pinnedLookups = [];
  tls.connect = function (options, cb) {
    assert.equal(typeof options.lookup, 'function', 'https.get must receive custom pinned lookup');
    const sock = new net.Socket();
    // Exercise both single-address and { all: true } forms on the pinned lookup callback.
    options.lookup(options.host, { family: 4 }, (err, addr, family) => {
      assert.ifError(err);
      options.lookup(options.host, { all: true }, (err2, allAddrs) => {
        assert.ifError(err2);
        pinnedLookups.push({ single: { addr, family }, all: allAddrs, sni: options.servername });
        sock.connect(localPort, '127.0.0.1');
      });
    });
    return origTlsConnect({ ...options, socket: sock, ca: cert }, cb);
  };

  const ok = await registry.fetchUrl('https://rebind.example.test:443/.well-known/proof', 5000);
  assert.equal(ok.status, 200);
  assert.equal(ok.body, 'host=rebind.example.test;sni=rebind.example.test');
  assert.equal(dnsCalls, 1, 'DNS must be resolved exactly once; socket connect must use pinned IP');
  assert.equal(pinnedLookups.length, 1);
  assert.deepEqual(pinnedLookups[0], {
    single: { addr: '93.184.216.34', family: 4 },
    all: [{ address: '93.184.216.34', family: 4 }],
    sni: 'rebind.example.test',
  });

  // Redirect response must be refused without following Location or making a second fetch.
  dnsCalls = 0;
  const hitsBefore = serverHits;
  await assert.rejects(
    () => registry.fetchUrl('https://rebind.example.test/redirect', 5000),
    /redirect refused \(HTTP 302\)/
  );
  assert.equal(dnsCalls, 1);
  assert.equal(serverHits, hitsBefore + 1);
});

test('public POST /operators refuses non-standard ports, credentials, and IPv6 private/translation literals', async t => {
  const s = await startRegistry(t, { OPERATORS_LOCAL: '0' });
  const secret = crypto.createHash('sha256').update('operator-ssrf-test').digest('hex');
  const key = signOperator(secret, {
    arca_operator: 1,
    operator: '00'.repeat(32),
    genesis_hash: TESTNET_GENESIS,
    api: 'https://example.org/arca',
    assets: [{ asset: '11'.repeat(32), min_leaf: '1000' }],
    keepers: { keys: [], required: 0 },
    exit_delay_units: { min: 1, max: 10 },
    expiry: { batch_lifetime_seconds: 1000, exit_deadline_seconds: 100 },
    templates: { version: 1, list: ['vtxo-1'] },
    contact: { name: 'Test', domain: 'example.org' },
    issued_at: Math.floor(Date.now() / 1000),
  }).pub;

  const makeSigned = api => {
    const record = {
      arca_operator: 1,
      operator: key,
      genesis_hash: TESTNET_GENESIS,
      api,
      assets: [{ asset: '11'.repeat(32), min_leaf: '1000' }],
      keepers: { keys: [], required: 0 },
      exit_delay_units: { min: 1, max: 10 },
      expiry: { batch_lifetime_seconds: 1000, exit_deadline_seconds: 100 },
      templates: { version: 1, list: ['vtxo-1'] },
      contact: { name: 'Test', domain: 'example.org' },
      issued_at: Math.floor(Date.now() / 1000),
    };
    return { record, signature: signOperator(secret, record).sig };
  };

  const withCreds = await s.post('/operators', makeSigned('https://user:pass@example.org/arca'));
  assert.equal(withCreds.status, 400);
  assert.match(withCreds.body.error, /without credentials/);

  const customPort = await s.post('/operators', makeSigned('https://example.org:8443/arca'));
  assert.equal(customPort.status, 502);
  assert.match(customPort.body.error, /non-standard port/);

  for (const blockedUrl of [
    'https://[::1]/arca',
    'https://[fe90::1]/arca',
    'https://[::ffff:127.0.0.1]/arca',
    'https://[64:ff9b::127.0.0.1]/arca',
    'https://[2002:7f00:1::]/arca',
    'https://[2001::1]/arca',
  ]) {
    const res = await s.post('/operators', makeSigned(blockedUrl));
    assert.equal(res.status, 502, blockedUrl);
    assert.match(res.body.error, /non-public address/, blockedUrl);
  }
});

// ---------- 2. On-chain confirmation enforcement & RESERVED_TICKERS ----------

async function fakeAssetElectrs(t, state) {
  const server = http.createServer((req, res) => {
    if (req.url === '/block-height/0') {
      res.writeHead(200);
      return res.end(TESTNET_GENESIS);
    }
    let m = req.url.match(/^\/asset\/([0-9a-f]{64})$/);
    if (m && state.assets[m[1]]) {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify(state.assets[m[1]]));
    }
    m = req.url.match(/^\/tx\/([0-9a-f]{64})$/);
    if (m && state.txs[m[1]]) {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify(state.txs[m[1]]));
    }
    m = req.url.match(/^\/scripthash\/([0-9a-f]{64})$/);
    if (m) {
      const entry = state.scripts[m[1]] || { confirmed: 0, mempool: 0 };
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({
        chain_stats: { funded_txo_count: entry.confirmed },
        mempool_stats: { funded_txo_count: entry.mempool },
      }));
    }
    res.writeHead(404);
    res.end('not found');
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  return `http://127.0.0.1:${server.address().port}`;
}

function makeIssuanceFixture(contract, prevoutLabel, confirmed) {
  const ch = registry.contractHash(contract);
  const displayContractHash = Buffer.from(ch, 'hex').reverse().toString('hex');
  const prevoutTxid = crypto.createHash('sha256').update(`prev:${prevoutLabel}`).digest('hex');
  const prevoutVout = 0;
  const issuanceTxid = crypto.createHash('sha256').update(`tx:${prevoutLabel}`).digest('hex');
  const assetId = registry.deriveAssetId(prevoutTxid, prevoutVout, ch, null);
  return {
    assetId,
    issuanceTxid,
    assetJson: {
      asset_id: assetId,
      issuance_txin: { txid: issuanceTxid, vin: 0 },
      status: { confirmed },
    },
    txJson: {
      txid: issuanceTxid,
      status: confirmed ? { confirmed: true, block_height: 100 } : { confirmed: false },
      vin: [
        {
          txid: prevoutTxid,
          vout: prevoutVout,
          issuance: { is_reissuance: false, contract_hash: displayContractHash },
        },
      ],
      vout: [],
    },
  };
}

test('0-conf mempool asset issuances and contract instances are rejected and cannot squat tickers', async t => {
  const state = { assets: {}, txs: {}, scripts: {} };
  const electrs = await fakeAssetElectrs(t, state);
  const s = await startRegistry(t, { SEQ_ELECTRS_URL: electrs });

  const kp1 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const kp2 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });

  // Attacker broadcasts an unconfirmed (mempool) issuance claiming ticker "ACME".
  const unconfirmedContract = {
    name: 'Mempool Squat Attempt',
    ticker: 'ACME',
    precision: 8,
    entity: { domain: 'squatter.example.com' },
    issuer_pubkey: compressedPubkey(kp1.publicKey),
    version: 0,
  };
  const f1 = makeIssuanceFixture(unconfirmedContract, 'mempool-squatter', false);
  state.assets[f1.assetId] = f1.assetJson;
  state.txs[f1.issuanceTxid] = f1.txJson;

  let r = await s.post('/', { asset_id: f1.assetId, contract: unconfirmedContract });
  assert.equal(r.status, 400);
  assert.match(r.body.error, /not yet confirmed on chain/);
  assert.equal((await s.get(`/${f1.assetId}`)).status, 404, 'unconfirmed issuance must not be persisted');

  // Also test when asset endpoint omits status and tx.status.confirmed is false or missing.
  state.assets[f1.assetId] = { asset_id: f1.assetId, issuance_txin: { txid: f1.issuanceTxid, vin: 0 } };
  r = await s.post('/', { asset_id: f1.assetId, contract: unconfirmedContract });
  assert.equal(r.status, 400);
  assert.match(r.body.error, /not yet confirmed on chain/);

  delete state.txs[f1.issuanceTxid].status;
  r = await s.post('/', { asset_id: f1.assetId, contract: unconfirmedContract });
  assert.equal(r.status, 400);
  assert.match(r.body.error, /not yet confirmed on chain/);

  // Legitimate issuer confirms an on-chain issuance for "ACME" and succeeds without 409 conflict.
  const confirmedContract = {
    name: 'Acme Token',
    ticker: 'ACME',
    precision: 8,
    entity: { domain: 'acme.example.com' },
    issuer_pubkey: compressedPubkey(kp2.publicKey),
    version: 0,
  };
  const f2 = makeIssuanceFixture(confirmedContract, 'confirmed-legit', true);
  state.assets[f2.assetId] = f2.assetJson;
  state.txs[f2.issuanceTxid] = f2.txJson;

  r = await s.post('/', { asset_id: f2.assetId, contract: confirmedContract });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.verified, true);
  assert.equal(r.body.verified_chain, true);
  assert.equal(r.body.contract.ticker, 'ACME');

  // Contract instance registration: mempool-only output must be rejected; confirmed output accepted.
  const tplDir = path.join(__dirname, 'fixtures', 'sequentia-contracts', 'templates', 'faucet_drip');
  const descriptor = fs.readFileSync(path.join(tplDir, 'descriptor.json'), 'utf8');
  const vectors = fs.readFileSync(path.join(tplDir, 'vectors.json'), 'utf8');
  const source = fs.readFileSync(path.join(tplDir, 'faucet_drip.simf'), 'utf8');
  const tplRes = await s.post('/admin/contracts', {
    descriptor,
    sources: { 'faucet_drip.simf': source },
    vectors,
    publisher: { domain: 'sequentiatestnet.com', name: 'Operator' },
  }, true);
  assert.equal(tplRes.status, 200);

  const vec0 = JSON.parse(vectors).addresses[0];
  const scripthash = crypto.createHash('sha256').update(Buffer.from(vec0.script_pubkey, 'hex')).digest('hex');
  state.scripts[scripthash] = { confirmed: 0, mempool: 2 };

  r = await s.post(`/contracts/${tplRes.body.template_hash}/instances`, {
    params: vec0.params,
    genesis: TESTNET_GENESIS,
  });
  assert.equal(r.status, 400);
  assert.match(r.body.error, /^no output pays /);
  assert.equal((await s.get(`/contracts/instances/${vec0.script_pubkey}`)).status, 404);

  state.scripts[scripthash] = { confirmed: 1, mempool: 0 };
  r = await s.post(`/contracts/${tplRes.body.template_hash}/instances`, {
    params: vec0.params,
    genesis: TESTNET_GENESIS,
  });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.script_pubkey, vec0.script_pubkey);
});

test('RESERVED_TICKERS blocks squatting of mainnet and testnet canonical tickers on registration and succession', async t => {
  const canonical = ['SEQ', 'BTC', 'SBTC', 'tSEQ', 'tBTC', 'tSBTC', 'USDX', 'EURX', 'GOLD', 'WBTC', 'SILVR', 'OILX'];
  for (const tk of canonical) {
    assert.equal(registry.RESERVED_TICKERS.has(tk.toLowerCase()), true, `${tk} must be in RESERVED_TICKERS`);
  }

  const state = { assets: {}, txs: {}, scripts: {} };
  const electrs = await fakeAssetElectrs(t, state);
  const s = await startRegistry(t, { SEQ_ELECTRS_URL: electrs, RESERVED_TICKERS: 'CUSTOMRSV' });

  const kp = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const pub = compressedPubkey(kp.publicKey);

  for (const ticker of ['SEQ', 'seq', 'BTC', 'btc', 'SBTC', 'sBtc', 'tSEQ', 'tBTC', 'tSBTC', 'CUSTOMRSV', 'customrsv']) {
    const c = {
      name: `Attempt ${ticker}`,
      ticker,
      precision: 8,
      entity: { domain: 'example.com' },
      issuer_pubkey: pub,
      version: 0,
    };
    const fx = makeIssuanceFixture(c, `reserved-${ticker}`, true);
    state.assets[fx.assetId] = fx.assetJson;
    state.txs[fx.issuanceTxid] = fx.txJson;
    const r = await s.post('/', { asset_id: fx.assetId, contract: c });
    assert.equal(r.status, 409, `ticker ${ticker} must be rejected with 409`);
    assert.match(r.body.error, /is reserved/);
  }

  // Register a valid non-reserved ticker, then verify succession cannot claim a reserved ticker either.
  const baseContract = {
    name: 'Valid Asset',
    ticker: 'VALD',
    precision: 8,
    entity: { domain: 'example.com' },
    issuer_pubkey: pub,
    version: 0,
  };
  const validFx = makeIssuanceFixture(baseContract, 'valid-base', true);
  state.assets[validFx.assetId] = validFx.assetJson;
  state.txs[validFx.issuanceTxid] = validFx.txJson;
  assert.equal((await s.post('/', { asset_id: validFx.assetId, contract: baseContract })).status, 200);

  for (const reserved of ['SEQ', 'BTC', 'SBTC', 'tBTC', 'tSBTC']) {
    const next = { ...baseContract, ticker: reserved };
    const msg = registry.successionMessage(validFx.assetId, next);
    const sig = crypto.sign('sha256', Buffer.from(msg, 'utf8'), kp.privateKey).toString('hex');
    const r = await s.post('/succeed', { asset_id: validFx.assetId, contract: next, signature: sig });
    assert.equal(r.status, 409, `succeed to ${reserved} must be rejected with 409`);
    assert.match(r.body.error, /is reserved/);
  }
});

// ---------- 3. BIP340 32-byte x-only & 33-byte ECDSA succession ----------

test('x-only BIP340 assets register and rotate cleanly without bricking future successions', async t => {
  const state = { assets: {}, txs: {}, scripts: {} };
  const electrs = await fakeAssetElectrs(t, state);
  const s = await startRegistry(t, { SEQ_ELECTRS_URL: electrs });

  const x1 = xonlyPair('issuer-xonly-1');
  const x2 = xonlyPair('issuer-xonly-2');
  const ec1 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const ec1Pub = compressedPubkey(ec1.publicKey);

  // Off-curve 32-byte x-only and 33-byte compressed keys are rejected by validateContract.
  const offCurveX = 'eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34';
  assert.ok(registry.validateContract({
    name: 'Bad X',
    ticker: 'BADX',
    precision: 8,
    entity: { domain: 'example.com' },
    issuer_pubkey: offCurveX,
    version: 0,
  }).some(e => /not a valid secp256k1/.test(e)));
  assert.ok(registry.validateContract({
    name: 'Bad Compressed',
    ticker: 'BADC',
    precision: 8,
    entity: { domain: 'example.com' },
    issuer_pubkey: '02' + offCurveX,
    version: 0,
  }).some(e => /not a valid secp256k1/.test(e)));
  assert.ok(registry.validateContract({
    name: 'Bad Prefix',
    ticker: 'BADP',
    precision: 8,
    entity: { domain: 'example.com' },
    issuer_pubkey: '04' + x1.pub,
    version: 0,
  }).some(e => /33-byte compressed or 32-byte x-only/.test(e)));

  // Register an asset directly with a 32-byte BIP340 x-only issuer_pubkey.
  const c1 = {
    name: 'Taproot Issued Token',
    ticker: 'TAPT1',
    precision: 6,
    entity: { domain: 'one.example.com' },
    issuer_pubkey: x1.pub,
    version: 0,
  };
  const fx = makeIssuanceFixture(c1, 'xonly-initial', true);
  state.assets[fx.assetId] = fx.assetJson;
  state.txs[fx.issuanceTxid] = fx.txJson;
  let r = await s.post('/', { asset_id: fx.assetId, contract: c1 });
  assert.equal(r.status, 200, JSON.stringify(r.body));

  const signSchnorrFor = (sec, nextContract) => {
    const msg = registry.successionMessage(fx.assetId, nextContract);
    const digest = crypto.createHash('sha256').update(msg, 'utf8').digest();
    return schnorrSign(sec, digest).toString('hex');
  };
  const signEcdsaFor = (privKey, nextContract) => {
    const msg = registry.successionMessage(fx.assetId, nextContract);
    return crypto.sign('sha256', Buffer.from(msg, 'utf8'), privKey).toString('hex');
  };

  // Non-hex signature -> 400; wrong x-only key -> 403; ECDSA DER sig on x-only key -> 403.
  const c2 = { ...c1, name: 'Taproot Token v2', ticker: 'TAPT2', entity: { domain: 'two.example.com' }, issuer_pubkey: x2.pub };
  r = await s.post('/succeed', { asset_id: fx.assetId, contract: c2, signature: 'zzzz' });
  assert.equal(r.status, 400);
  r = await s.post('/succeed', { asset_id: fx.assetId, contract: c2, signature: signSchnorrFor(x2.sec, c2) });
  assert.equal(r.status, 403);
  r = await s.post('/succeed', { asset_id: fx.assetId, contract: c2, signature: signEcdsaFor(ec1.privateKey, c2) });
  assert.equal(r.status, 403);

  // Refuses rotating to an off-curve x-only key so the asset can never be bricked.
  const badNext = { ...c2, issuer_pubkey: offCurveX };
  r = await s.post('/succeed', { asset_id: fx.assetId, contract: badNext, signature: signSchnorrFor(x1.sec, badNext) });
  assert.equal(r.status, 400);
  assert.match(r.body.error, /not a valid secp256k1/);

  // Hop 1: 32-byte x-only (x1) -> 32-byte x-only (x2)
  r = await s.post('/succeed', { asset_id: fx.assetId, contract: c2, signature: signSchnorrFor(x1.sec, c2) });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.contract.issuer_pubkey, x2.pub);

  // Hop 2: 32-byte x-only (x2) -> 33-byte compressed ECDSA (ec1)
  const c3 = { ...c2, name: 'Taproot Token v3', ticker: 'TAPT3', entity: { domain: 'three.example.com' }, issuer_pubkey: ec1Pub };
  r = await s.post('/succeed', { asset_id: fx.assetId, contract: c3, signature: signSchnorrFor(x2.sec, c3) });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.contract.issuer_pubkey, ec1Pub);

  // Schnorr 64-byte signature against a 33-byte ECDSA key must be rejected with 403.
  const c4 = { ...c3, name: 'Taproot Token v4', ticker: 'TAPT4', entity: { domain: 'four.example.com' }, issuer_pubkey: x1.pub };
  r = await s.post('/succeed', { asset_id: fx.assetId, contract: c4, signature: signSchnorrFor(x2.sec, c4) });
  assert.equal(r.status, 403);

  // Hop 3: 33-byte compressed ECDSA (ec1) -> 32-byte x-only (x1)
  r = await s.post('/succeed', { asset_id: fx.assetId, contract: c4, signature: signEcdsaFor(ec1.privateKey, c4) });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.contract.issuer_pubkey, x1.pub);

  // Hop 4: 32-byte x-only (x1) -> 32-byte x-only (x2) again, proving round-trip rotation works.
  const c5 = { ...c4, name: 'Taproot Token v5', ticker: 'TAPT5', entity: { domain: 'five.example.com' }, issuer_pubkey: x2.pub };
  r = await s.post('/succeed', { asset_id: fx.assetId, contract: c5, signature: signSchnorrFor(x1.sec, c5) });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.successions.length, 4);
  assert.equal(r.body.origin_contract.ticker, 'TAPT1');
});
