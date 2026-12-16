# WP DSGVO Form

DSGVO-konformes Formular-Plugin für WordPress mit AES-256-GCM-Verschlüsselung der Formular-Payloads.

![WordPress](https://img.shields.io/badge/WordPress-6.8%2B-blue)
![PHP](https://img.shields.io/badge/PHP-8.1%2B-purple)
![License](https://img.shields.io/badge/License-GPLv2-green)
![Version](https://img.shields.io/badge/Version-1.4.1-orange)

> Plugin-Version: 1.4.1 · Release-Details: [readme.txt](readme.txt).

## Überblick

WP DSGVO Form ist ein WordPress-Plugin für datenschutzkonforme Kontaktformulare. Die Formular-Payloads werden mit AES-256-GCM verschlüsselt in der Datenbank gespeichert. Technische Metadaten wie IDs, Zeitstempel und Status sind davon ausgenommen. Das Plugin wurde mit Fokus auf die Anforderungen der DSGVO (Datenschutz-Grundverordnung) entwickelt.

### Hauptfunktionen

- **AES-256-GCM Verschlüsselung** der Formular-Payloads (at-rest)
- **Konfigurierbarer Formular-Builder** in der Admin-UI mit Feldbreiten-Steuerung
- **Gutenberg-Block** für einfache Einbindung in Beiträge und Seiten
- **CAPTCHA-Integration** mit selbstgehostetem Service (kein externer Script-Load)
- **Einwilligungstexte** mit sprachspezifischer Versionierung (Art. 7 DSGVO)
- **Automatische fristenbasierte Löschung** abgelaufener, nicht eingeschränkter Einsendungen; Art.-18-Einsendungen bleiben ausgenommen
- **Empfänger-Login** mit eigenen Rollen (Reader, Supervisor)
- **Irreversibler Bearbeitet-Status** mit Bearbeiter und Zeitpunkt in den Einsendungsdetails
- **Datei-Upload** mit serverseitiger Verschlüsselung
- **WordPress Privacy Data Exporter/Eraser** (Art. 15, 17 DSGVO; Anhänge im Export nur als Metadaten)
- **Audit-Log** für Supervisor-Zugriffe
- **Internationalisierung** — 6 Sprachen (de_DE, en_US, fr_FR, es_ES, it_IT, sv_SE)

## Architektur

```
wp-dsgvo-form/
├── wp-dsgvo-form.php          # Plugin-Einstiegspunkt, Hooks
├── includes/                   # PHP-Klassen (Namespace: WpDsgvoForm\)
│   ├── Admin/                  # Admin-Seiten (FormEditPage, Settings, etc.)
│   ├── Api/                    # REST-Endpunkte
│   ├── Captcha/                # CAPTCHA-Validierung
│   ├── Encryption/             # EncryptionService, KeyManager, KekRotation
│   ├── Models/                 # Datenmodelle (Form, Submission, ConsentVersion)
│   ├── Privacy/                # WordPress Privacy Exporter/Eraser
│   ├── Recipient/              # Empfängerbereich und Einsendungsansichten
│   ├── Security/               # CSP-Header und IP-Auflösung
│   └── Submission/             # Bearbeitet-Service, Exception, Metadaten-Renderer
├── src/                        # React-Quellcode (Gutenberg Block)
├── build/                      # Kompilierte Block-Assets
├── public/js/                  # captcha.min.js (lokal gebündelt)
├── languages/                  # .pot/.po/.mo Übersetzungsdateien
├── templates/                  # E-Mail- und Consent-Templates
└── tests/                      # PHPUnit-Tests
```

### Datenbank

Alle Custom Tables verwenden `$wpdb->prefix`:

| Tabelle | Inhalt |
|---------|--------|
| `{$wpdb->prefix}dsgvo_forms` | Formular-Konfigurationen |
| `{$wpdb->prefix}dsgvo_fields` | Feld-Definitionen pro Formular |
| `{$wpdb->prefix}dsgvo_submissions` | Einsendungen; Formular-Payloads AES-256-GCM-verschlüsselt, technische Metadaten unverschlüsselt |
| `{$wpdb->prefix}dsgvo_submission_files` | Metadaten verschlüsselter Datei-Uploads |
| `{$wpdb->prefix}dsgvo_form_recipients` | Empfänger pro Formular |
| `{$wpdb->prefix}dsgvo_consent_versions` | Einwilligungstexte (versioniert, pro Sprache) |
| `{$wpdb->prefix}dsgvo_audit_log` | Audit-Log |

### Rollen

| Rolle | Slug | Zugriff |
|-------|------|---------|
| Einsendungs-Leser | `wp_dsgvo_form_reader` | Nur eigene zugewiesene Formulare |
| Supervisor | `wp_dsgvo_form_supervisor` | Alle Formulare (mit Audit-Logging) |

## Datenschutz-Features

| DSGVO-Artikel | Umsetzung |
|---------------|-----------|
| Art. 5 Abs. 1 lit. c (Datenminimierung) | Kein externer Script-Load, CAPTCHA lokal gebündelt |
| Art. 6 Abs. 1 lit. a (Einwilligung) | Hard-Block — Formular nur mit angekreuzter Checkbox absendbar |
| Art. 6 Abs. 1 lit. b (Vertrag) | Unterstützt als alternative Rechtsgrundlage |
| Art. 7 Abs. 1 (Nachweispflicht) | Einwilligungstexte unveränderlich versioniert |
| Art. 12 Abs. 1 (Verständliche Sprache) | Consent-Texte pro Sprache konfigurierbar, Fail-Closed bei fehlender Übersetzung |
| Art. 15 (Auskunftsrecht) | WordPress Privacy Data Exporter; Dateianhänge nur als Metadaten |
| Art. 17 (Recht auf Löschung) | WordPress Privacy Data Eraser + fristenbasierte automatische Löschung nicht eingeschränkter Einsendungen; Art.-18-Einsendungen sind ausgenommen |
| Art. 18 (Einschränkung) | Einsendungen können als eingeschränkt markiert werden |
| Art. 25 (Privacy by Design) | Verschlüsselung at-rest, HMAC-basierter Blind Index |
| Art. 30 (Verarbeitungsverzeichnis) | Audit-Log aller Datenzugriffe |

Der automatische WordPress-Export enthält bei Dateianhängen nur Name, MIME-Typ und Dateigröße, nicht die Originaldateien. Falls erforderlich, stellt der Betreiber Originalanhänge über einen separat betriebenen, identitätsgeprüften und auditierten Prozess außerhalb dieses automatischen Exports bereit. Einschränkungen nach Art. 18, laufende Löschungen (Pending) und sonstige gesetzliche Bedingungen sind dabei zu beachten.

## Voraussetzungen

- PHP 8.1 oder höher
- WordPress 6.8 oder höher (getestet bis WordPress 7.2)
- OpenSSL PHP-Extension
- `DSGVO_FORM_ENCRYPTION_KEY` in `wp-config.php` definiert

## Installation

1. Plugin-ZIP hochladen unter **Plugins > Installieren > Plugin hochladen**.
2. Plugin aktivieren.
3. Verschlüsselungs-Key in `wp-config.php` eintragen:

   ```php
   define( 'DSGVO_FORM_ENCRYPTION_KEY', 'Ihr-Base64-encodierter-256bit-Key' );
   ```

4. Unter **DSGVO Formulare > Einstellungen** die gewünschten Optionen konfigurieren.
5. Neues Formular erstellen und per Gutenberg-Block einbinden.

Für Entwicklung und npm-basierte Prüfungen wird Node.js 24.15.0 verwendet; Node.js ist keine Laufzeitvoraussetzung für das Plugin.

Die Plugin-Check-CI-Matrix prüft die unterstützten WordPress-Versionen 6.8 bis 7.2.

## Upgrade auf 1.4.0: kryptografische Header

Neue Datensätze verwenden Crypto-Version 1 mit zeilen-/kontextgebundenem AES-GCM-AAD und authentifizierten Header-MACs. Vorhandene V0-Datensätze ohne gültige MACs und authentifizierten Guard werden über normale Anwendungszugriffe nicht entschlüsselt. Die Header-Migration läuft nicht automatisch.

Vor der Migration müssen Datenbank und verschlüsselte Dateiablage gesichert sowie der konfigurierte KEK sicher aufbewahrt werden. Verifizieren Sie unabhängig eine gemeinsame Baseline, die beide Backup-Bestandteile umfasst. Der Fingerprint ist der SHA-256 des verifizierten gemeinsamen Baseline-Artefakts oder Manifests; die Anwendung prüft nur dessen Format und bindet ihn an den authentifizierten Guard. Sie verifiziert weder die Backup-Inhalte noch deren historische Integrität vor dieser Baseline.

Beispiel für ein unabhängig verifiziertes Manifest, das Datenbank- und Dateiablage-Backup gemeinsam referenziert, sowie den expliziten WP-CLI-Aufruf:

```sh
VERIFIED_BACKUP_SHA256="$(shasum -a 256 /secure/path/verified-backup-manifest | awk '{ print $1 }')"
wp dsgvo-form rotate-kek --migrate-crypto-headers --baseline-fingerprint="$VERIFIED_BACKUP_SHA256" --confirm-trusted-baseline --batch-size=100
```

Der Befehl authentifiziert vorhandene Header-Metadaten in wiederaufnehmbaren Batches; Payload-Chiffretexte werden nicht neu verschlüsselt. Ungültige vorhandene MACs brechen ab und werden nicht ersetzt. Die Migration ist separat von KEK-Rotation/Lookup-Rehash auszuführen. Nach einer KEK-Rotation verwendet `--rehash-only` standardmäßig den aktuell in `wp-config.php` konfigurierten KEK. Alternativ kann `--new-key=<base64-key>` mit dem bei der Rotation verwendeten Schlüssel angegeben werden. Schlüssel vertraulich behandeln; keine echten Schlüssel in Beispiele oder Logs übernehmen.

> **Wichtig:** Seiten mit DSGVO-Formularen sollten vom Seiten-Cache ausgeschlossen werden (z.B. WP Super Cache, W3 Total Cache, LiteSpeed Cache). Gecachte Seiten können abgelaufene CAPTCHA-Tokens und WordPress-Nonces enthalten.

## FAQ

### Wo werden die Formulardaten gespeichert?

Die Formular-Payloads werden AES-256-GCM verschlüsselt in eigenen Datenbanktabellen gespeichert. Technische Metadaten wie IDs, Zeitstempel und Status bleiben unverschlüsselt. Die Entschlüsselung der Payloads erfolgt nur bei berechtigtem Zugriff.

### Was passiert bei der Deinstallation?

Alle Plugin-Daten werden vollständig gelöscht: Datenbanktabellen, Rollen, Capabilities, Optionen, verschlüsselte Upload-Dateien und Cron-Jobs.

### Welche Rechtsgrundlagen werden unterstützt?

Das Plugin unterstützt die Rechtsgrundlagen "Einwilligung" (Art. 6 Abs. 1 lit. a DSGVO) und "Vertragsdurchführung" (Art. 6 Abs. 1 lit. b DSGVO). Bei "Einwilligung" werden Einwilligungstexte versioniert gespeichert.

### Brauche ich einen externen CAPTCHA-Dienst?

Nein. Das Plugin nutzt einen selbstgehosteten CAPTCHA-Service. Das Widget-Script wird lokal gebündelt — kein externer Script-Load, keine IP-Übertragung beim Seitenaufruf.

## Changelog

### 1.4.1

- Normale Einsendungen bleiben in der Admin-Liste sichtbar, auch bei vorhandener Löschberechtigung.
- Ausstehende Löschungen sind über einen ausdrücklich ausgewählten, berechtigungsgeprüften Metadatenfilter mit barrierefreiem Label zugänglich.
- Release-ZIPs enthalten den festen Hauptordner `wp-dsgvo-form/`, damit WordPress die bestehende Installation aktualisiert.
- WP-CLI-Flags verwenden die tatsächliche Namespace-Funktions-API statt einer nicht vorhandenen Utility-Klasse.
- Nach erfolgreicher oder bereits abgeschlossener Header-Migration werden alte Formular-Header aus dem Cache entfernt; authentifizierte V0-Daten können danach ohne veraltete Metadaten entschlüsselt werden.
- Bestehende Daten und Verschlüsselungsschlüssel bleiben unverändert; die expliziten Header-Migrationsanforderungen aus 1.4.0 gelten weiterhin.

### 1.4.0

- Irreversibler Bearbeitet-Status für Einsendungen mit Bearbeiter und Zeitpunkt.
- Bearbeitet wird in Admin- und Empfängerlisten vor ungelesen/gelesen angezeigt; ein eingeschränkter Status bleibt separat sichtbar.
- Retry-sichere Löschung mit Pending-Markierungen: bei Fehlern bleiben Datensätze für normale Ansichten gesperrt und können nur mit Löschberechtigung erneut bearbeitet werden.
- Art.-18-Einschränkungen begrenzen die Einsicht auf Admin-/Supervisor-Übersicht; eingeschränkte Einsendungen werden nicht gelöscht.
- Erforderliche Audit-Ereignisse schlagen fail-closed fehl: geschützte Vorgänge werden bei nicht möglichem Logging abgebrochen.
- Neue Crypto-Version 1 bindet AES-GCM-AAD an Zeilenkontext und authentifiziert Crypto-Header per MAC; vorhandene V0-Header erfordern die ausdrücklich bestätigte WP-CLI-Baseline-Migration.
- Plugin Check läuft als Matrix für WordPress 6.8–7.2 mit fest gepinnter Action-Version, Prüfung der aufgelösten Core-Version und Erkennung von Datenbankfehler-Ausgaben.
- JavaScript-Tooling und npm-Entwicklungsabhängigkeiten aktualisiert; CI verwendet Node.js 24.15.0.

### 1.1.0

- Internationalisierung: 6 Sprachen (de_DE, en_US, fr_FR, es_ES, it_IT, sv_SE)
- FormEditor: Feldbreiten-Konfiguration
- FirstLoginNotice für neue Empfänger
- Eraser-Bugs behoben (Pagination-Drift, done-Flag Endlosschleife)
- Controller-Platzhalter in Einwilligungstemplates (Art. 7 Abs. 2+3 DSGVO)
- DSFA-Hinweis, CAPTCHA-Settings-Toggle, Cache-Exclusion

### 1.0.7

- WordPress Plugin Checker Fixes (PHPCS, Prefixing, SQL)
- WordPress Privacy Data Exporter/Eraser (Art. 15 + 17 DSGVO)
- Datenschutzhinweis-Baustein via `wp_add_privacy_policy_content()`
- Consent legal_basis-Check und Locale-Whitelist
- WP_Filesystem für Dateioperationen

### 1.0.6

- CAPTCHA-Integration komplett überarbeitet
- captcha.min.js lokal gebündelt mit SRI-Hash

### 1.0.5

- Erste vollständige Release
- DSGVO-konforme Formulare mit AES-256-Verschlüsselung
- Formular-Builder, Gutenberg-Block, Empfänger-Login

## Haftungsausschluss

Dieses Plugin stellt technische Maßnahmen zur Unterstützung der DSGVO-Konformität bereit (Verschlüsselung, Einwilligungsverwaltung, fristenbasierte automatische Löschung nicht eingeschränkter Einsendungen, Audit-Logging). Es ersetzt jedoch keine Rechtsberatung.

Der Betreiber der Website ist für die korrekte Konfiguration des Plugins, die rechtliche Prüfung der Einwilligungstexte, die Einhaltung der Aufbewahrungsfristen sowie die Erstellung eines vollständigen Verarbeitungsverzeichnisses selbst verantwortlich. Bei Fragen zur datenschutzrechtlichen Konformität wenden Sie sich bitte an Ihren Datenschutzbeauftragten oder einen spezialisierten Rechtsanwalt.

## Lizenz

GPLv2 or later — siehe [LICENSE](https://www.gnu.org/licenses/gpl-2.0.html).
