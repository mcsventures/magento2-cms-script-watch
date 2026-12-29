# Magento 2 CMS Script Watch

Free Magento 2 module from M-Connect Media. It scans the places in your database where attackers hide card skimmers and JavaScript loaders (CMS blocks, CMS pages, the design configuration, layout updates and MySQL triggers), checks new content the moment it is saved, and emails you when it finds a script that looks wrong. It never changes anything.

- Product page: [mconnectmedia.com/magento-2-cms-script-watch.html](https://www.mconnectmedia.com/magento-2-cms-script-watch.html)
- Background and manual checks: [Finding malware in Magento CMS blocks](https://www.mconnectmedia.com/blog/magento-cms-block-malware/)

## The problem

Many Magento infections never touch a file. The attacker signs in with a stolen admin password, or uses a hole such as PolyShell or SessionReaper, and pastes a `<script>` tag into a CMS block or into Content > Design > Configuration > HTML Head. That content is stored in the database, so a file scanner, `git status` or a file integrity check finds nothing.

In October 2026 Sansec reported a loader campaign that stored its code in the `cms_block` table, used markers such as `fpCode` and `se_referrer`, and cached its payload in the shopper's browser ([report on GBHackers](https://gbhackers.com/magento-cms-blocks/amp/)). An older attack added a MySQL trigger that wrote the script back every time an order was placed, so deleting it by hand did not last ([Sansec](https://sansec.io/research/triggered-malware)). Another stored layout XML in the `layout_update` table that ran system commands on every cart page view ([Sansec](https://sansec.io/research/magento-xml-backdoor)).

Magento does not tell anyone when a script appears in any of these places.

## What this module does

- **Scheduled scan.** Once an hour a cron job reads `cms_block.content`, `cms_page.content`, `cms_page.layout_update_xml`, `cms_page.custom_layout_update_xml`, every `core_config_data` value whose path matches `design/%` (you can change the list), `layout_update.xml`, and the triggers of the Magento database from `information_schema.TRIGGERS`. It reads 500 rows at a time and stops after 60 seconds; the next run continues where it stopped.
- **Rules.** It reports:
  - `<script src>` from a host that is not on your allowlist and not one of your store base URL hosts (High), and `<iframe src>` from such a host (Medium);
  - `eval(`, `atob(`, `String.fromCharCode(`, `new Function(` (High) and `unescape(` (Medium);
  - base64 text that decodes to a URL, a script tag or a `.js` file (High);
  - the loader markers `fpCode` and `se_referrer`, `navigator.webdriver` checks and code that sets an `onclick` attribute (High);
  - `localStorage` reads and writes and WebSocket connections (Medium);
  - every inline `<script>` block (Low, so you have a list of all scripts on record);
  - in layout XML: `xsi:type="object"` arguments, `Assert\` classes and PHP function names such as `system` or `shell_exec` as values (High);
  - triggers that do anything other than Magento's own `INSERT IGNORE INTO ..._cl` indexer writes (High), and triggers not named `trg_...` (Medium).
- **Check on save.** When a CMS block, CMS page or a watched config value is saved (admin, REST or code that uses the models), the same rules run on the new content and findings are recorded at once. The check never blocks or slows down the save in any way you would notice.
- **Findings page.** Content > Elements > Script Watch lists every finding with severity, source (with a link to edit the block or page), field, rule, domain, a snippet, first and last seen times and whether it is still present. Filter by status, severity, source and presence. Mark a finding as reviewed, mark several at once, or allowlist the domain of a finding. Each action asks you to confirm first. "Scan Now" runs the scan for up to 20 seconds.
- **Email.** Every 5 minutes a cron job sends one email listing new findings at Medium or higher, up to 50 per email, highest first. Each finding is emailed once. If a finding disappears and later comes back, it goes back to New and is emailed again, which is how a re-inserting trigger shows up.
- **CLI.** `bin/magento mconnect:scriptwatch:scan` runs a full scan and prints a table or JSON. Use `--dry-run` to print without saving. It exits with code 1 when any Medium or High finding exists, so you can use it in monitoring.
- **Cleanup.** A daily cron job deletes findings that are reviewed or gone and were last seen more than 180 days ago.

<!-- mcm-screenshots:start -->
## Video guide

[![Cms Script Watch for Magento 2 video guide](docs/guide-poster.jpg)](docs/guide.mp4)

Click the image to watch the video guide (MP4).

## Screenshots

![Cms Script Watch for Magento 2: Script Watch findings, newest risks first](docs/findings-grid.png)
*Script Watch findings, newest risks first* Every script, iframe or trigger from a host you did not allow is listed with where it sits, the rule it broke and a snippet. A block saved a minute ago already shows as High.

![Cms Script Watch for Magento 2: High findings that are still present](docs/findings-high-only.png)
*High findings that are still present* Filter to High and still present to see what needs action today. Each row links to the block, page or config value, so you can remove the code or allowlist the domain.

![Cms Script Watch for Magento 2: Settings for scans, checks on save and alerts](docs/settings.png)
*Settings for scans, checks on save and alerts* Choose which config paths to scan, which script domains you trust, whether database triggers are checked, and who gets an email when something new turns up.

![Cms Script Watch for Magento 2, step by step](docs/flow.gif)

<!-- mcm-screenshots:end -->

## What it does not do

- It never edits or deletes CMS content, configuration, layout updates or triggers. Removing a script is your decision.
- It does not scan files, product or category descriptions, email templates, widget parameters, or MySQL events and stored procedures.
- It cannot see scripts that a theme file, an extension or an allowed third party domain loads at runtime. If a Google Tag Manager container you allowlisted is taken over, this module will not notice.
- Pattern rules can be fooled by new obfuscation and can match harmless content. Treat a finding as "look at this", not as proof.
- Direct SQL changes are not caught by the check on save. The hourly scan finds them.
- If the database user cannot read `information_schema.TRIGGERS`, the trigger check is skipped and a warning is logged.
- Nothing is sent to any outside server. Emails go only to the addresses you set.

## Settings

Stores > Configuration > M-Connect Media > CMS Script Watch. All settings are global (default scope).

| Setting | Config path | Default |
|---|---|---|
| Enabled | `mconnect_cms_script_watch/general/enabled` | `1` |
| Scheduled Scan: Enabled | `mconnect_cms_script_watch/scan/enabled` | `1` |
| Config Paths to Scan | `mconnect_cms_script_watch/scan/config_paths` | `design/%` |
| Allowed Script Domains | `mconnect_cms_script_watch/scan/allowed_domains` | `googletagmanager.com, google-analytics.com, gstatic.com, google.com, youtube.com, youtube-nocookie.com, vimeo.com` |
| Scan Layout Updates | `mconnect_cms_script_watch/scan/layout_updates` | `1` |
| Check Database Triggers | `mconnect_cms_script_watch/scan/triggers` | `1` |
| Rows per Batch | `mconnect_cms_script_watch/scan/batch_size` | `500` |
| Time Budget per Cron Run (Seconds) | `mconnect_cms_script_watch/scan/time_budget` | `60` |
| Check on Save: Enabled | `mconnect_cms_script_watch/save_watch/enabled` | `1` |
| Email Alert: Enabled | `mconnect_cms_script_watch/alert/enabled` | `1` |
| Send Alerts To | `mconnect_cms_script_watch/alert/recipients` | empty, uses the General Contact email |
| Email Sender | `mconnect_cms_script_watch/alert/sender` | `general` |
| Email Findings From Severity | `mconnect_cms_script_watch/alert/min_severity` | `2` (Medium and High) |
| Keep Reviewed and Resolved Findings For (Days) | `mconnect_cms_script_watch/log/retention_days` | `180` |

Subdomains of an allowed host are allowed too. With Enabled set to No, the cron jobs and the save check do nothing and no email is sent. The CLI command still runs when you call it.

The first scan after install can find content that was already there. If it finds Medium or High items, you get one email listing them. Look at each one, mark it as reviewed or allowlist the domain, and from then on you only hear about new ones.

The findings page and the settings have their own admin role resources. A second resource, "Review Findings, Allowlist Domains and Run Scans", controls the buttons.

## Requirements

| | |
|---|---|
| Magento | Open Source or Adobe Commerce 2.4.4 or later |
| Tested on | 2.4.8 and 2.4.9 |
| PHP | 7.4 or later (any version your Magento release supports) |
| Modules | `Magento_Backend`, `Magento_Cms`, `Magento_Config`, `Magento_Email`, `Magento_Store` |

Magento cron must run for the scheduled scan, the email and the cleanup.

## Install with Composer

```bash
composer config repositories.magento2-cms-script-watch vcs https://github.com/mcsventures/magento2-cms-script-watch
composer require mconnect/module-cms-script-watch:^1.0
bin/magento module:enable Mconnect_CmsScriptWatch
bin/magento setup:upgrade
bin/magento setup:di:compile        # production mode only
bin/magento cache:flush
```

## Install manually

Copy the repository contents to `app/code/Mconnect/CmsScriptWatch`, then run the same `bin/magento` commands as above.

## Check that it works

1. Confirm the module and its table:

```bash
bin/magento module:status Mconnect_CmsScriptWatch
mysql -e "SHOW CREATE TABLE mconnect_cms_script_finding\G" your_database
```

2. Run a scan without saving anything:

```bash
bin/magento mconnect:scriptwatch:scan --dry-run
```

3. On a staging copy, add a test script to a CMS block in Content > Elements > Blocks, for example `<script src="https://example.net/test.js"></script>`, and save. Open Content > Elements > Script Watch. A High `external_script` finding for `example.net` is at the top, with "save" in the Detected By column. Remove the script again afterwards.

4. Read the findings straight from the table:

```bash
mysql -e "SELECT severity, source_type, source_label, rule_code, domain, last_seen_at FROM mconnect_cms_script_finding ORDER BY finding_id DESC LIMIT 10" your_database
```

Times in the table are UTC; the admin page shows them in your store time zone. Scan runs, emails and errors are logged in `var/log/cms_script_watch.log`.

## Uninstall

```bash
bin/magento module:disable Mconnect_CmsScriptWatch
composer remove mconnect/module-cms-script-watch
bin/magento setup:upgrade
bin/magento cache:flush
```

If the `mconnect_cms_script_finding` table is still there afterwards and you do not need it, drop it with `DROP TABLE mconnect_cms_script_finding;`.

## Need help with your store?

This module is free under the MIT license and comes without warranty. Report problems in [GitHub issues](https://github.com/mcsventures/magento2-cms-script-watch/issues).

If the module found a script you did not add, the store needs more than a quick delete: the way in, admin users, triggers and files all need checking. Our team does that in a [Magento security audit](https://www.mconnectmedia.com/magento-security-audit). For month to month care, see our [Magento support services](https://www.mconnectmedia.com/magento-support-services), or [contact us](https://www.mconnectmedia.com/contact).

Need the findings in Slack or your SIEM, or more tables scanned? Our [Magento module development](https://www.mconnectmedia.com/magento-module-development) team can add it.

## More free extensions from M-Connect Media

- Payflow Guard: [GitHub](https://github.com/mcsventures/magento2-payflow-guard), [product page](https://www.mconnectmedia.com/magento-2-payflow-guard.html)
- Admin Login Alert: [GitHub](https://github.com/mcsventures/magento2-admin-login-alert), [product page](https://www.mconnectmedia.com/magento-2-admin-login-alert.html)
- Security Headers: [GitHub](https://github.com/mcsventures/magento2-security-headers), [product page](https://www.mconnectmedia.com/magento-2-security-headers.html)
- Store Health Check: [GitHub](https://github.com/mcsventures/magento2-store-health-check), [product page](https://www.mconnectmedia.com/magento-2-store-health-check.html)
- Cron Watchdog: [GitHub](https://github.com/mcsventures/magento2-cron-watchdog), [product page](https://www.mconnectmedia.com/magento-2-cron-watchdog.html)
- Spam Registration Blocker: [GitHub](https://github.com/mcsventures/magento2-spam-registration-blocker), [product page](https://www.mconnectmedia.com/magento-2-spam-registration-blocker.html)

- Admin Account Alert: [GitHub](https://github.com/mcsventures/magento2-admin-account-alert) | [Product page](https://www.mconnectmedia.com/magento-2-admin-account-alert.html)

- CSP Report Collector: [GitHub](https://github.com/mcsventures/magento2-csp-report-collector) | [Product page](https://www.mconnectmedia.com/magento-2-csp-report-collector.html)

- Failed Payment Log: [GitHub](https://github.com/mcsventures/magento2-failed-payment-log) | [Product page](https://www.mconnectmedia.com/magento-2-failed-payment-log.html)

- Pending Order Cancel: [GitHub](https://github.com/mcsventures/magento2-pending-order-cancel) | [Product page](https://www.mconnectmedia.com/magento-2-pending-order-cancel.html)

- Email Log: [GitHub](https://github.com/mcsventures/magento2-email-log) | [Product page](https://www.mconnectmedia.com/magento-2-email-log.html)

- CMS Revision History: [GitHub](https://github.com/mcsventures/magento2-cms-revision-history) | [Product page](https://www.mconnectmedia.com/magento-2-cms-revision-history.html)

- Low Stock Digest: [GitHub](https://github.com/mcsventures/magento2-low-stock-digest) | [Product page](https://www.mconnectmedia.com/magento-2-low-stock-digest.html)

- Guest Cart Guard: [GitHub](https://github.com/mcsventures/magento2-guest-cart-guard) | [Product page](https://www.mconnectmedia.com/magento-2-guest-cart-guard.html)

- Admin Action Log: [GitHub](https://github.com/mcsventures/magento2-admin-action-log) | [Product page](https://www.mconnectmedia.com/magento-2-admin-action-log.html)

- Admin Session Manager: [GitHub](https://github.com/mcsventures/magento2-admin-session-manager) | [Product page](https://www.mconnectmedia.com/magento-2-admin-session-manager.html)

- Category Mass Assign: [GitHub](https://github.com/mcsventures/magento2-category-mass-assign) | [Product page](https://www.mconnectmedia.com/magento-2-category-mass-assign.html)

- Order Fraud Hold: [GitHub](https://github.com/mcsventures/magento2-order-fraud-hold) | [Product page](https://www.mconnectmedia.com/magento-2-order-fraud-hold.html)

- Guest Coupon Limit: [GitHub](https://github.com/mcsventures/magento2-guest-coupon-limit) | [Product page](https://www.mconnectmedia.com/magento-2-guest-coupon-limit.html)

- Order Comment Author: [GitHub](https://github.com/mcsventures/magento2-order-comment-author) | [Product page](https://www.mconnectmedia.com/magento-2-order-comment-author.html)

- Group Minimum Order: [GitHub](https://github.com/mcsventures/magento2-group-minimum-order) | [Product page](https://www.mconnectmedia.com/magento-2-group-minimum-order.html)

- Salable Qty Fixer: [GitHub](https://github.com/mcsventures/magento2-salable-qty-fixer) | [Product page](https://www.mconnectmedia.com/magento-2-salable-qty-fixer.html)

- Promo Mass Actions: [GitHub](https://github.com/mcsventures/magento2-promo-mass-actions) | [Product page](https://www.mconnectmedia.com/magento-2-promo-mass-actions.html)

All our Magento 2 extensions: [https://www.mconnectmedia.com/magento-2-extensions.html](https://www.mconnectmedia.com/magento-2-extensions.html)

## License

MIT. See [LICENSE](LICENSE).
