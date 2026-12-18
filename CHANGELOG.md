# Changelog

## 1.0.1 - 2026-12-18
- The findings page now escapes the finding id in every id, for and form attribute. The page looks and works the same.
- The Settings link on the findings page shows only for admin users who may open the module settings.
- A source link (CMS block, CMS page, design configuration, widgets) shows only when the admin user may open that page. Otherwise the name is shown as plain text.

## 1.0.0 - 2026-12-10
- First release.
- Hourly cron scan of `cms_block`, `cms_page` (content and layout update XML), `core_config_data` paths matching `design/%` (configurable), `layout_update.xml` and the database triggers in `information_schema.TRIGGERS`. Runs in batches of 500 rows with a 60 second time budget and resumes on the next run.
- Rules for external script and iframe hosts that are not on the allowlist, `eval`, `atob`, `String.fromCharCode`, `new Function`, `unescape`, base64 text that decodes to a URL or script, the loader markers `fpCode` and `se_referrer`, `navigator.webdriver` checks, injected `onclick` handlers, `localStorage`, WebSockets, inline scripts, object arguments and PHP function names in layout XML, and triggers that do more than write to Magento changelog tables.
- Save-time check on CMS block, CMS page and config value saves.
- Findings table `mconnect_cms_script_finding`, deduplicated by fingerprint. A finding that comes back after it was gone is set to New again.
- Admin page Content > Elements > Script Watch with filters, Mark as reviewed, Allowlist domain and Scan now. Every action asks for confirmation.
- Email digest every 5 minutes for new findings at Medium or higher, up to 50 per email.
- CLI command `bin/magento mconnect:scriptwatch:scan` with `--dry-run` and `--format=table|json`.
- Daily purge of reviewed or no longer present findings older than 180 days.
- Read-only: never changes CMS content, configuration or triggers.
