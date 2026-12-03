# LutronRadioRA3

This plugin adds RadioRA 3 support to HomeBridge.

> **Security-hardened fork.** This fork fixes private-key logging, unverified TLS to the processor, an XSS in the settings page, and outdated dependencies with known advisories found in upstream `0.1.0`. It also repairs upstream `main`, which no longer built. For each change and why it was made, see [SECURITY.md](SECURITY.md).
>
> Install it straight from GitHub, which builds on install. Uninstall the upstream plugin first, because both register the `LutronRadioRA3` platform:
>
> ```sh
> npm install github:nberk2/homebridge-lutron-radiora3#v0.1.1
> ```
>
> Your existing config and pairing credentials carry over unchanged.

It currently supports:

* Sunnata Keypads
* Sunnata Hybrid Keypads
* Some Pico remotes (untested)

Because HomeKit control for dimmers and switches, etc, are natively supported by the Smart Bridge, this plugin doesn't implement them.

This project is based on [lutron-leap-js](https://github.com/thenewwazoo/lutron-leap-js) and [homebridge-lutron-caseta-leap](https://github.com/thenewwazoo/homebridge-lutron-caseta-leap/). To provide optimal RadioRA 3 support, I have decided to make it a separate piece of code.

## Development setup

(rough notes)

* Check this out
* Make changes
* `rm ~/.homebridge/accessories/cachedAccessories; DEBUG='leap:*,HAP-NodeJS:Accessory' npm run watch`
* `npm run lint`
* `npm test` (builds, then runs the security regression tests in `test/`)

## Notice

The leap portion of this plugin is GPL-3.0 as per the original [lutron-leap-js](https://github.com/thenewwazoo/lutron-leap-js) library.

