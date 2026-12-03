# Security changes in this fork

This fork of [cyaneous/homebridge-lutron-radiora3](https://github.com/cyaneous/homebridge-lutron-radiora3) fixes the issues found in a security review of upstream `main` (commit `b198de9`, September 2024) and the published npm package `homebridge-lutron-radiora3@0.1.0`. The review found no malicious code: the plugin has no install scripts and makes no internet calls, and it talks only to RadioRA 3 processors on the local network. Everything below is a weakness, not a backdoor.

`npm test` covers each fix with a regression test in [`test/security.test.js`](test/security.test.js). The tests run against real local TLS servers, so you don't need Lutron hardware to run them.

## Why this matters

When you pair the plugin, the processor issues it a client certificate with the **Admin** role. Anyone holding that private key has full control of the lighting system. Every fix below protects that key, or protects the event stream that drives your HomeKit automations.

## Changes

| # | Issue in upstream | Fix | Files |
|---|---|---|---|
| 1 | Private key written to logs. The settings page logged the full credentials, private key included, every time it connected to a processor, and the platform logged them again at debug level on startup. Homebridge logs are often shared to get support. | Removed both log statements. The CSR response log now records only the status code. | `homebridge-ui/server.js`, `src/platform.ts` |
| 2 | TLS didn't verify the processor (`rejectUnauthorized: false`). Any device on the LAN that answered mDNS for the processor could impersonate it, read traffic, and inject fake button presses that fire HomeKit automations. The same gap during pairing allowed a capture of the CSR exchange. | Certificate chains are now verified against the CA saved at pairing plus Lutron's root CA (`lutron-root`, valid until 2036). The hostname check stays off, because processors are reached by IP and their certificate names don't match it. This matches [pylutron-caseta](https://github.com/gurumitts/pylutron-caseta), the library Home Assistant uses for RA3. The minimum TLS version is 1.2, replacing a hard pin to exactly 1.2. | `src/leap/LeapClient.ts`, `src/leap/PairingClient.ts`, `src/leap/LutronRootCA.ts` |
| 3 | Settings page XSS. Values from unauthenticated mDNS packets (`systype`, processor ID, IP) were inserted with `innerHTML` unescaped. A spoofed TXT record could run script in the settings page, which can read the stored key. | All discovery values are HTML-escaped before rendering, and so is the connection-failure toast. | `homebridge-ui/public/index.html` |
| 4 | Stale dependencies with published advisories: `node-forge` (≤1.4.3, 30 advisories), `ip-address` (≤10.7.3, high), `uuid` (<11.1.1, moderate). | `node-forge` upgraded to ^1.4.4. `ip-address` and `uuid` removed in favor of Node built-ins (`net.isIPv4`, `crypto.randomUUID`). `@homebridge/plugin-ui-utils` upgraded to ^1.0.3. Dev tooling updated: TypeScript 5, typescript-eslint 8, ESLint 8.57, rimraf 6. `npm audit --omit=dev` reports 0 vulnerabilities. | `package.json`, `src/leap/ProcessorFinder.ts`, `src/leap/LeapClient.ts` |

## Related fixes made along the way

- **Upstream `main` didn't build.** Commit `b198de9` moved `SunnataKeypad.ts` to the repo root instead of renaming it inside `src/`, and the file names no longer matched their imports on case-sensitive filesystems. The published 0.1.0 predates that commit. Files are now `src/sunnataKeypad.ts`, `src/buttonTracker.ts` and `src/picoRemote.ts`, matching the imports and the published `dist/` names.
- **Pairing socket close handler never ran.** The handler was wrapped in an extra arrow function, so a dropped pairing connection was never reset.
- **Key-generation callback checked the wrong condition.** `err !== undefined` worked only because forge passes `null` on success. It now rejects on any truthy error.
- **Lint covers `src/leap/`.** The old glob `src/**.ts` skipped the protocol code where most of these fixes live. `prepublishOnly` now runs lint and the tests, and `lint` no longer rewrites files.
- **`prepare` script added**, so installing straight from GitHub builds `dist/`.
- **IPv6 link-local detection** now covers all of `fe80::/10`. Upstream's `ip-address` check matched only `fe80::/64`. Otherwise address selection is unchanged.

## Known limitations and residual risk

- **Trusting `lutron-root` trusts every genuine Lutron device.** Another Lutron processor, or a key extracted from one, would still pass the chain check. Pinning the processor's own certificate would close this, but that needs the server certificate captured at pairing, and verifying it requires real hardware. pylutron-caseta accepts the same trade-off.
- **`tinkerhub-mdns` is unmaintained** (last release 2022) and parses untrusted multicast packets. It has no published advisories. Replacing it means rewriting discovery, which needs hardware to validate. Fix 3 removes the main way a malicious mDNS record could do harm.
- **`@homebridge/plugin-ui-utils` 2.x** is ESM-only and requires Node 22.12+. This fork stays on 1.x, so Node 20 hosts keep working.
- **`nodemon`** (dev-only, used by `npm run watch`) pulls in a `minimatch` version with a moderate advisory. It isn't installed with the plugin.
- **Node 20 or later is now required.** Node 18 is end-of-life, and the updated build tooling needs Node 20.

## What wasn't verified

The changes were tested against local TLS servers, not against a real RadioRA 3 processor. The CA chain behavior comes from pylutron-caseta's production use with RA3. Before you rely on the plugin, pair it once and check that the processor shows **Connected** in the plugin settings. If verification fails against real hardware, the Homebridge log shows a TLS certificate error rather than silently connecting.

## Upgrading from upstream

Your existing `config.json` block and pairing credentials work unchanged; the platform name is still `LutronRadioRA3`. Uninstall the upstream package before you install this fork, because both register the same platform name.
