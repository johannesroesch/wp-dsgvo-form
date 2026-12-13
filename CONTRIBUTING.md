# Contributing to wp-dsgvo-form

## Prerequisites

- **PHP 8.1+**
- **Composer** — [getcomposer.org](https://getcomposer.org/)
- **Node.js 24.15.0** (CI version; supported range: `^24.15.0 || >=26.0.0`) and **npm**
- **WordPress CI coverage:** 6.8–7.2 (Plugin Check matrix)
- **WP-CLI** — required for i18n scripts (`wp i18n make-pot`, `make-mo`, `make-json`). Install: [wp-cli.org](https://wp-cli.org/#installing)

## Setup

```sh
composer install
npm ci
```

## Build

```sh
npm run build          # Build JS/CSS for production
npm run start          # Watch mode for development
```

## Linting

```sh
composer lint           # PHP_CodeSniffer (WordPress standards)
composer lint:fix       # Auto-fix PHP lint issues
composer analyze        # PHPStan static analysis (level 6)
npm run lint:js         # ESLint (WordPress preset)
npm run lint:css        # Stylelint (WordPress preset)
```

## Testing

```sh
composer test           # PHPUnit (unit + integration)
npm run test:js         # Vitest (JavaScript tests)
npm run test:js -- --coverage  # Run Vitest with coverage (CI command)
```

JavaScript tests use the project config in `vitest.config.mjs` and setup in `vitest.setup.js`.

## Release preparation

The next planned release target is **1.4.0**. This release-preparation PR is a **Draft** and deliberately excludes the Quickfix-owned `.github/workflows/release.yml`; that workflow update is a separate follow-up.

- Require a green current `main` CI, including the WordPress Plugin Check matrix for 6.8–7.2.
- Verify the product-owned plugin header and `readme.txt` metadata are finalized and reviewed for version 1.4.0, minimum WordPress 6.8, and tested up to 7.2. This guide does not edit product metadata.
- Prepare `release/1.4.0` as a Draft PR. Merge only after the CI and required peer, quality, security, architecture, and functional approvals pass.
- Do **not** tag or publish from this Draft PR: the inherited `main` release workflow is still tag-triggered and creates a non-Draft release. Wait until the separately reviewed two-job release-workflow follow-up is present on `main`.
- Under that follow-up flow, after merge and green CI, create the annotated `v1.4.0` tag on the verified merge commit. The guard builds the ZIP and creates a **Draft GitHub Release**, not a published release.
- Complete post-build expert and artifact review, resolve the Core-5 functional veto with the user, and publish the Draft only after separate explicit user authorization.

The tag-triggered release workflow validates the tag, `main` ancestry, product version metadata, merged release PR, and the target commit's CI checks before the full release build. There is no `workflow_dispatch` alternative.

**Caution:** `bin/build-release.sh --dry-run` is not a no-write preview. It still bumps the plugin header/readme stable tag, installs dependencies, performs the production build and SRI updates, and runs Composer steps; it only skips creating the ZIP. Do not use it before CI is green when a non-mutating check is required.

## Internationalization (i18n)

Text-Domain: `wp-dsgvo-form` | Supported locales: de_DE, en_US, fr_FR, es_ES, it_IT, sv_SE

```sh
npm run i18n:pot        # Extract strings to POT template
npm run i18n:mo         # Compile PO → MO (binary)
npm run i18n:json       # Compile PO → JSON (for JS)
npm run i18n:build      # All three in sequence
```

All translatable strings must use `__()`, `_e()`, `esc_html__()` etc. with text-domain `wp-dsgvo-form`.

## Environment

Copy `.env.example` to `.env` for local configuration. Never commit `.env` with real values.
