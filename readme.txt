=== WP DSGVO Form ===
Contributors: johannesroesch
Tags: gdpr, contact form, encryption, privacy
Requires at least: 6.8
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 1.4.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

GDPR-compliant contact form plugin with AES-256-GCM encryption of submitted form payloads.

== Description ==

WP DSGVO Form is a WordPress plugin for GDPR-compliant contact forms. Form payloads are stored AES-256-GCM encrypted in the database; technical metadata such as IDs, timestamps, and status is not encrypted.

**Main Features:**

* AES-256-GCM encryption of submitted form payloads
* Configurable form builder in the admin UI
* Gutenberg block for easy embedding
* CAPTCHA integration (self-hosted service)
* Consent texts with versioning (Art. 7 GDPR)
* Automatic expiry-based deletion of non-restricted submissions; Art. 18 restricted submissions are excluded
* Recipient login with custom roles (Reader, Supervisor)
* Irreversible "Bearbeitet" status with processor and timestamp in submission details
* File upload with server-side encryption
* WordPress Privacy Data Exporter/Eraser (Art. 15, 17 GDPR; attachment metadata only in the export)
* Audit log for Supervisor access

**Privacy:**

* Encryption at rest (AES-256-GCM) for submitted form payloads; technical metadata such as IDs, timestamps, and status remains unencrypted
* HMAC-based blind index for data subject requests (Art. 15 GDPR)
* Automatic expiry-based deletion of non-restricted submissions (Art. 17 GDPR); Art. 18 restricted submissions are excluded
* Restriction of processing possible (Art. 18 GDPR)
* Consent texts immutably versioned (Art. 7 para. 1 GDPR)
* No external script loading — CAPTCHA widget bundled locally

The automatic WordPress personal-data export includes only attachment name, MIME type, and file size—not original files. If required, the operator provides original attachments through a separately operated, identity-verified, and audited process outside this automatic export. Art. 18 restrictions, pending deletions, and other applicable legal requirements must be respected.

**Requirements:**

* PHP 8.1 or higher
* WordPress 6.8 or higher
* OpenSSL PHP extension
* DSGVO_FORM_ENCRYPTION_KEY defined in wp-config.php

== Installation ==

1. Upload the plugin ZIP under Plugins > Add New > Upload Plugin.
2. Activate the plugin.
3. Add the encryption key to `wp-config.php`:

`define( 'DSGVO_FORM_ENCRYPTION_KEY', 'your-base64-encoded-256bit-key' );`

4. Configure the desired options under DSGVO Forms > Settings.
5. Create a new form and embed it via the Gutenberg block.

== Frequently Asked Questions ==

= Where is form data stored? =

Form payloads are stored AES-256-GCM encrypted in custom database tables. Technical metadata such as IDs, timestamps, and status is not encrypted. Payload decryption only occurs on authorized access.

= What happens on uninstall? =

All plugin data is completely deleted: database tables, roles, capabilities, options, encrypted upload files, and cron jobs.

= Which legal bases are supported? =

The plugin supports the legal bases "Consent" (Art. 6 para. 1 lit. a GDPR) and "Contract performance" (Art. 6 para. 1 lit. b GDPR). For "Consent", consent texts are stored with versioning.

= Do I need an external CAPTCHA service? =

No. The plugin uses a self-hosted CAPTCHA service. The widget script is bundled locally — no external script loading, no IP transfer on page load.

= Do I need to exclude pages with forms from caching? =

Yes. Pages with DSGVO forms should be excluded from page caching (e.g. WP Super Cache, W3 Total Cache, LiteSpeed Cache). Cached pages may contain expired CAPTCHA tokens and WordPress nonces, causing failed form submissions.

== Changelog ==

= 1.4.1 =
* Fixed normal submissions being hidden from administrators with deletion permission.
* Added an explicitly selectable, access-controlled pending-deletion metadata view with an accessible filter label.
* Fixed release ZIPs to contain the stable wp-dsgvo-form/ directory so WordPress updates the existing installation.
* Fixed WP-CLI flag handling to use the actual namespace-function API.
* Invalidated cached form headers after successful or already-complete crypto-header migration, allowing authenticated legacy decryption without stale metadata.

= 1.4.0 =
* Added an irreversible processing marker that records who marked an unrestricted submission as processed and when.
* Prioritized the processed status in admin and recipient lists while keeping restricted status separate.
* Added retry-safe deletion with pending markers; pending rows are blocked from normal access and retries require deletion authorization.
* Restricted submissions are available only for Admin/Supervisor oversight and are excluded from deletion paths.
* Required audit events now fail closed: protected operations abort if their audit entry cannot be recorded.
* New crypto-version-1 writes use row/context-bound AES-GCM AAD and authenticated header MACs; existing V0 headers require explicit WP-CLI baseline migration.
* Updated Plugin Check CI matrix to WordPress 6.8–7.2, pinned the action revision, and added checks for resolved core versions and database-error output.
* Updated JavaScript tooling and npm development dependencies; CI uses Node.js 24.15.0.

= 1.3.0 =
* Security: npm dependencies updated to 0 vulnerabilities
* ESLint flat config for ESLint v10
* WordPress Plugin Checker compatibility fixes

= 1.1.0 =
* Internationalization: 6 languages (de_DE, en_US, fr_FR, es_ES, it_IT, sv_SE)
* FormEditor: field width configuration
* FirstLoginNotice for new recipients
* Eraser bug fixes (pagination drift, done-flag infinite loop)
* Controller placeholders in consent templates (Art. 7 para. 2+3 GDPR)
* DSFA notice, CAPTCHA settings toggle, cache exclusion

= 1.0.7 =
* WordPress Plugin Checker fixes (PHPCS, prefixing, SQL)
* WordPress Privacy Data Exporter/Eraser (Art. 15 + 17 GDPR)
* Privacy policy notice via wp_add_privacy_policy_content()
* Consent legal_basis check and locale whitelist

= 1.0.5 =
* First complete release
* GDPR-compliant forms with AES-256 encryption
* Form builder, Gutenberg block, recipient login

== Upgrade Notice ==

= 1.4.1 =
Hotfix for the admin submission list and installation ZIP structure. Preserve existing data and encryption keys. No automatic crypto-header migration is performed; upgrades from 1.3.0 or earlier must also follow the 1.4.0 upgrade instructions below.

= 1.4.0 =
Requires WordPress 6.8 or later. Update WordPress before upgrading the plugin.

Crypto-version-0 records without valid row MACs and an authenticated migration guard are not decrypted through normal application access. No automatic crypto-header migration is performed. Before migrating, secure backups of the database and encrypted file storage, and securely preserve the configured KEK. Independently verify a common baseline covering both backup components. The fingerprint must be the 64-character lowercase SHA-256 digest of that verified common baseline artifact or manifest; the plugin checks its format and binds it to the authenticated guard but cannot verify backup contents or prove historical integrity before that baseline.

Example using an independently verified manifest that references both the database and encrypted file-storage backups:

`VERIFIED_BACKUP_SHA256="$(shasum -a 256 /secure/path/verified-backup-manifest | awk '{ print $1 }')"`

`wp dsgvo-form rotate-kek --migrate-crypto-headers --baseline-fingerprint="$VERIFIED_BACKUP_SHA256" --confirm-trusted-baseline --batch-size=100`

The explicit, restartable migration updates header MAC metadata only; encrypted payloads are not rewritten. Existing invalid MACs cause the operation to stop, not be replaced. Run it separately from KEK rotation and lookup rehash. After KEK rotation, `--rehash-only` uses the currently configured KEK by default; alternatively, pass `--new-key=<base64-key>` with the key used in the committed rotation. Keep keys confidential; never put real keys in examples or logs.

= 1.3.0 =
Security update: npm dependencies updated, ESLint v10 compatibility, Plugin Checker fixes.
