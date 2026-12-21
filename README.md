# domain-watchdog

Self-hosted monitor for DNS, email security (SPF/DKIM/DMARC/MTA-STS), SSL/TLS, HTTP security headers and blocklist reputation. Each domain gets a score and grade, and changes from the approved baseline raise an alert.

## Groups

Create groups under **Manage groups** on the dashboard (e.g. one per client or project) and assign domains from the add form, the dropdown on each row, or the domain report page. Each group gets an overall score (the average of its domains), a count of domains below the low-score threshold (60%) and its lowest-scoring domain. Click a group card to filter the table.

The table sorts lowest score first by default (changed domains always on top). Rows below 60% or on a blocklist get a red edge, rows below 80% an amber edge.

## Reputation checks

Each check queries DNS blocklists for the domain (Spamhaus DBL, SURBL, URIBL) and for its web and mail server IPs (Spamhaus ZEN, SpamCop). A new listing raises an alert like any other change.

Most blocklists refuse queries that come through public resolvers such as 1.1.1.1 or 8.8.8.8. If the report shows "Could not verify", either point the containers at a local recursive resolver (e.g. Unbound) or set `SPAMHAUS_DQS_KEY` to a free [Spamhaus DQS](https://www.spamhaus.com/free-trial/sign-up-for-a-free-data-query-service-account/) key. Lists that don't answer are left out of the score rather than counted as clean.
