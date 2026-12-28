# domain-watchdog

Self-hosted monitor for DNS, email security (SPF/DKIM/DMARC/MTA-STS), SSL/TLS, HTTP security headers and blocklist reputation. Each domain gets a score and grade, and changes from the approved baseline raise an alert.

## Groups

Create groups under **Manage groups** on the dashboard (e.g. one per client or project) and assign domains from the add form, the dropdown on each row, or the domain report page. Each group gets an overall score (the average of its domains), a count of domains below the low-score threshold (60%) and its lowest-scoring domain. Click a group card to filter the table.

The table sorts lowest score first by default (changed domains always on top). Rows below 60% or on a blocklist get a red edge, rows below 80% an amber edge.

## Adding domains in bulk

Open **Bulk add domains** on the dashboard and paste a list, one domain per line or separated by commas. URLs are trimmed to their hostname. To set a DKIM selector for one domain, put it after the domain on the same line (`example.com, google`). The selector and group fields under the list apply to everything else.

Domains already on the list are left unchanged, and anything that isn't a valid domain is reported and skipped. The dashboard then runs the first checks one at a time while the page is open. If you close it early, the rest are picked up by the daily run, or press **Check now** next time.

## Running checks

**Run All Checks**, the **Check** button on each row and the first check of a new domain all run in the background, one domain at a time, with a progress bar. Each row updates as its check finishes, and the totals, alerts and sort order update at the end. Keep the page open until it finishes: closing it drops the domains still waiting.

## Failed lookups

A lookup that fails (DNS timeout, RDAP rate limit, blocklist not answering) is retried once. If it still fails, the last known value is kept, no change alert is raised, and the domain's report page lists what couldn't be refreshed. A record that DNS confirms is gone still alerts as removed.

If a site stops answering while the watchdog itself is online, you get a single `[UNREACHABLE]` line instead of one "removed" line per header and certificate field.

## Domain age and registrar

The report page shows how long ago each domain was registered and who the registrar is, and flags domains registered in the last 30 days (`NEW_DOMAIN_DAYS` in `src/engine.php`). Neither affects the score or raises an alert.

Both come from the same registry (RDAP) lookup as the expiry date. If that lookup gives no expiry date, [whois.is](https://whois.is/developers) is asked instead. Its answers can be stored copies, so an expiry date from it is labelled "via whois.is", never raises an alert, and never replaces a later date from the registry. If whois.is is down, slow or rate limited, the check carries on without it, and the daily run stops asking until the next day.

Only domains whose registry lookup fails are sent to whois.is, and never subdomains, but it is a public service that keeps a history of the domains it looks up. To stop using it, set `WHOIS_FALLBACK_URL` in `src/engine.php` to `''`.

## Minimum TLS version

Each check offers the server TLS 1.0, 1.1 and 1.2 one at a time and records which it accepts. A server that still accepts anything older than TLS 1.2 fails the **Minimum TLS Version** check (6 points). To require TLS 1.3 instead, change `MIN_TLS_VERSION` at the top of `src/engine.php`.

If a server starts or stops accepting a version, that raises an alert like any other change. A probe that gets no clear answer keeps the last known value, or shows "Could not verify" and is left out of the score.

## Cloudflare fix links

When a domain uses Cloudflare's nameservers, checks on its report page that Cloudflare can fix get a **Fix in Cloudflare** link to the right dashboard page for that domain. Links for TLS, redirect, security.txt and header settings only appear when the site is also proxied through Cloudflare, because those settings do nothing for a DNS-only domain. The pages are listed in `CLOUDFLARE_FIXES` at the top of `src/engine.php`.

Monitored subdomains don't get links, as they have no nameservers of their own to identify the Cloudflare domain they belong to.

## Reputation checks

Each check queries DNS blocklists for the domain (Spamhaus DBL, SURBL, URIBL) and for its web and mail server IPs (Spamhaus ZEN, SpamCop). A new listing raises an alert like any other change.

Most blocklists refuse queries that come through public resolvers such as 1.1.1.1 or 8.8.8.8. If the report shows "Could not verify", either point the containers at a local recursive resolver (e.g. Unbound) or set `SPAMHAUS_DQS_KEY` to a free [Spamhaus DQS](https://www.spamhaus.com/free-trial/sign-up-for-a-free-data-query-service-account/) key. Lists that don't answer are left out of the score rather than counted as clean.
