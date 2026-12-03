// Regression tests for the fork's security hardening (see SECURITY.md).
// Run with `npm test`; they exercise the compiled dist/ output against real
// local TLS servers, so no Lutron hardware is needed.
'use strict';

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const vm = require('node:vm');
const forge = require('node-forge');

const { LeapClient, PairingClient, ProcessorFinder } = require('../dist/leap');

const ROOT = path.join(__dirname, '..');

// Builds a CA and a server certificate it signed. The server certificate's CN
// deliberately does not match 127.0.0.1, mirroring a real processor reached by IP.
function makePki() {
    const caKeys = forge.pki.rsa.generateKeyPair(2048);
    const ca = forge.pki.createCertificate();
    ca.publicKey = caKeys.publicKey;
    ca.serialNumber = '01';
    ca.validity.notBefore = new Date(Date.now() - 60000);
    ca.validity.notAfter = new Date(Date.now() + 86400000);
    const caName = [{ name: 'commonName', value: 'test-ca' }];
    ca.setSubject(caName);
    ca.setIssuer(caName);
    ca.setExtensions([{ name: 'basicConstraints', cA: true }, { name: 'keyUsage', keyCertSign: true, digitalSignature: true }]);
    ca.sign(caKeys.privateKey, forge.md.sha256.create());

    const srvKeys = forge.pki.rsa.generateKeyPair(2048);
    const srv = forge.pki.createCertificate();
    srv.publicKey = srvKeys.publicKey;
    srv.serialNumber = '02';
    srv.validity.notBefore = ca.validity.notBefore;
    srv.validity.notAfter = ca.validity.notAfter;
    srv.setSubject([{ name: 'commonName', value: 'radiora3-processor' }]);
    srv.setIssuer(caName);
    srv.sign(caKeys.privateKey, forge.md.sha256.create());

    return {
        caPem: forge.pki.certificateToPem(ca),
        serverCertPem: forge.pki.certificateToPem(srv),
        serverKeyPem: forge.pki.privateKeyToPem(srvKeys.privateKey),
        // Reused as the plugin's client credentials; the test server doesn't request them.
        clientKeyPem: forge.pki.privateKeyToPem(srvKeys.privateKey),
        clientCertPem: forge.pki.certificateToPem(srv),
    };
}

const pki = makePki();
const rogue = makePki(); // a CA the client does not trust

// close() destroys open sockets too, so a regression that lets a connection
// through fails the test instead of hanging on server.close().
function startServer(certPem, keyPem) {
    return new Promise((resolve) => {
        const sockets = new Set();
        const server = tls.createServer({ cert: certPem, key: keyPem }, (sock) => sock.on('error', () => undefined));
        server.on('connection', (sock) => {
            sockets.add(sock);
            sock.on('close', () => sockets.delete(sock));
        });
        const close = server.close.bind(server);
        server.close = () => {
            sockets.forEach((s) => s.destroy());
            return close();
        };
        server.listen(0, '127.0.0.1', () => resolve(server));
    });
}

test('LeapClient connects to a processor whose certificate chains to the stored CA', async () => {
    const server = await startServer(pki.serverCertPem, pki.serverKeyPem);
    const client = new LeapClient('127.0.0.1', server.address().port, pki.caPem, pki.clientKeyPem, pki.clientCertPem);
    try {
        await client.connect();
    } finally {
        client.close();
        server.close();
    }
});

test('LeapClient refuses a processor certificate from an untrusted CA', async () => {
    const server = await startServer(rogue.serverCertPem, rogue.serverKeyPem);
    const client = new LeapClient('127.0.0.1', server.address().port, pki.caPem, pki.clientKeyPem, pki.clientCertPem);
    try {
        await assert.rejects(client.connect(), /self.signed|unable to (get|verify)|certificate/i);
    } finally {
        client.close();
        server.close();
    }
});

test('PairingClient refuses a pairing endpoint with an untrusted certificate', async () => {
    const server = await startServer(rogue.serverCertPem, rogue.serverKeyPem);
    const client = new PairingClient('127.0.0.1', server.address().port);
    try {
        await assert.rejects(client.connect(), /self.signed|unable to (get|verify)|certificate/i);
    } finally {
        server.close();
    }
});

test('extractIp keeps upstream address selection without the ip-address package', () => {
    const finder = new ProcessorFinder();
    const pick = (hosts) => finder.extractIp(hosts.map((host) => ({ host, port: 8081 })));

    assert.strictEqual(pick(['192.168.1.20']), '192.168.1.20');
    assert.strictEqual(pick(['fe80:0:0:0:1:2:3:4', '192.168.1.20']), '192.168.1.20', 'link-local IPv6 skipped');
    assert.strictEqual(pick(['febf:0:0:0:1:2:3:4', '192.168.1.20']), '192.168.1.20', 'all of fe80::/10 skipped');
    assert.strictEqual(pick(['0:0:0:0:0:0:0:1', '192.168.1.20']), '192.168.1.20', 'loopback skipped');
    assert.strictEqual(pick(['fd00:0:0:0:1:2:3:4', '192.168.1.20']), 'fd00:0:0:0:1:2:3:4', 'routable full-form IPv6 preferred when listed first');
    assert.strictEqual(pick(['fd00::1', '192.168.1.20']), '192.168.1.20', 'compressed IPv6 ignored, as upstream did');
    assert.strictEqual(pick(['not-an-ip']), undefined);
});

test('settings page escapes mDNS-supplied values before inserting HTML', () => {
    const html = fs.readFileSync(path.join(ROOT, 'homebridge-ui/public/index.html'), 'utf8');
    const fn = html.match(/function escapeHtml\(value\) \{[\s\S]*?\n {4}\}/);
    assert.ok(fn, 'escapeHtml helper present');
    const escapeHtml = vm.runInNewContext(`(${fn[0]})`);
    assert.strictEqual(escapeHtml('<img src=x onerror="alert(1)">'), '&lt;img src=x onerror=&quot;alert(1)&quot;&gt;');
    assert.match(html, /\.map\(\(\[state, template\]\) => \[state, escapedState\(template\)\]\)/, 'every state template is wrapped');
});

test('credentials are never written to logs', () => {
    const sources = [
        fs.readFileSync(path.join(ROOT, 'homebridge-ui/server.js'), 'utf8'),
        fs.readFileSync(path.join(ROOT, 'dist/platform.js'), 'utf8'),
    ].join('\n');
    assert.doesNotMatch(sources, /JSON\.stringify\((secrets|these)\)/);
});
