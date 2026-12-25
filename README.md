# Stop WooCommerce Fake Orders

A WordPress plugin that slows down card testing and fake orders on a WooCommerce store. It checks the checkout form and the REST requests that place orders.

## What it does

- Limits requests per IP and checkout attempts per email
- Adds a honeypot, a JavaScript cookie and a small math CAPTCHA to the checkout
- Checks where Store API requests come from, or asks for an API key
- Bans IPs, and keeps allow and deny lists
- Clears the counters when a real order goes through
- Keeps a log of blocked requests, with CSV export

Needs WordPress 6.0, PHP 7.4 and WooCommerce. Redis is optional.

## Install

1. Download this repository as a zip.
2. In WordPress, go to Plugins > Add New > Upload Plugin and activate it.
3. Open WooCommerce > Stop Fake Orders.

The CAPTCHA on the block checkout is off by default. Try it on staging first. Express buttons (Apple Pay, Google Pay) and apps that order through the Store API cannot answer it.

## Screenshots

The data in these pictures comes from a test store.

| | |
|---|---|
| ![Status](docs/screenshots/01-status.png) | ![Recent events](docs/screenshots/08-recent-events.png) |
| ![Rate limits](docs/screenshots/02-rate-limits.png) | ![Browser challenges](docs/screenshots/05-browser-challenges.png) |
| ![Store API](docs/screenshots/10-store-api.png) | ![API hits](docs/screenshots/09-api-hits.png) |
| ![Edge gate](docs/screenshots/03-edge-gate.png) | ![Allow and deny lists](docs/screenshots/04-allow-deny.png) |
| ![Redis](docs/screenshots/06-redis.png) | ![Logs and export](docs/screenshots/07-logs-export.png) |

The CAPTCHA on the block checkout:

![Block checkout](docs/screenshots/11-block-checkout.png)
