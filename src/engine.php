<?php
declare(strict_types=1);

// Domains scoring below this are flagged as needing attention on the dashboard.
const LOW_SCORE_THRESHOLD = 60;

// Servers that accept anything older than this fail the "Minimum TLS Version" check. '1.2' or '1.3'.
const MIN_TLS_VERSION = '1.2';

// Versions probed on every check, whatever the minimum is, with their number in the TLS handshake.
const PROBED_TLS_VERSIONS = ['1.0' => 0x0301, '1.1' => 0x0302, '1.2' => 0x0303];

// Domains registered more recently than this many days are flagged on their report page (not scored).
const NEW_DOMAIN_DAYS = 30;

// Asked for registration details only when the registry lookup gives no expiry date. '' turns it off.
// This path answers any client; https://whois.is/{domain} redirects everything but curl to a web page.
const WHOIS_FALLBACK_URL = 'https://whois.is/api/text/';

// Parts of a snapshot that are fetched independently, so each can fail on its own.
// path => [label for the report page, [section, field] pairs it covers (null = whole section)]
const SNAPSHOT_PARTS = [
    'dns.A' => ['A records', [['dns', 'A']]],
    'dns.AAAA' => ['AAAA records', [['dns', 'AAAA']]],
    'dns.MX' => ['MX records', [['dns', 'MX']]],
    'dns.NS' => ['Nameservers', [['dns', 'NS']]],
    'dns.CAA' => ['CAA records', [['dns', 'CAA']]],
    'dns.DNSSEC_DS' => ['DNSSEC', [['dns', 'DNSSEC_DS']]],
    'dns.SPF' => ['SPF', [['dns', 'SPF']]],
    'dns.SPF_LOOKUPS' => ['SPF lookup count', [['dns', 'SPF_LOOKUPS']]],
    'dns.DMARC' => ['DMARC', [['dns', 'DMARC']]],
    'dns.DKIM' => ['DKIM', [['dns', 'DKIM']]],
    'dns.MTA_STS' => ['MTA-STS', [['dns', 'MTA_STS']]],
    'dns.TLS_RPT' => ['TLS reporting', [['dns', 'TLS_RPT']]],
    'dns.BIMI' => ['BIMI', [['dns', 'BIMI']]],
    'ssl' => ['SSL certificate', [['ssl', null]]],
    'tls.1.0' => ['TLS 1.0 support', [['tls', 'TLS 1.0']]],
    'tls.1.1' => ['TLS 1.1 support', [['tls', 'TLS 1.1']]],
    'tls.1.2' => ['TLS 1.2 support', [['tls', 'TLS 1.2']]],
    'registration' => ['Registration expiry', [['registration', null]]],
    'web.http' => ['HTTP response', [['web', 'http_status'], ['web', 'http_redirect']]],
    'web.https' => ['HTTPS response', [['web', 'status_code'], ['web', 'redirect'], ['web', 'headers']]],
    'web.security_txt' => ['security.txt', [['web', 'security_txt']]],
];

// Cloudflare dashboard page that fixes each check: check name => [page, label, needs the proxy].
// Settings that need the proxy do nothing for a domain that only uses Cloudflare for DNS.
const CLOUDFLARE_FIXES = [
    'SPF Record' => ['dns/records', 'DNS records', false],
    'SPF DNS Lookup Limit' => ['dns/records', 'DNS records', false],
    'DMARC Policy' => ['dns/records', 'DNS records', false],
    'DKIM Public Key' => ['dns/records', 'DNS records', false],
    'MTA-STS Policy' => ['dns/records', 'DNS records', false],
    'SMTP TLS Reporting' => ['dns/records', 'DNS records', false],
    'CAA Records' => ['dns/records', 'DNS records', false],
    'DNSSEC Signing' => ['dns/settings', 'DNSSEC settings', false],
    'Certificate Validity' => ['ssl-tls/edge-certificates', 'Edge Certificates', true],
    'TLS Protocol Version' => ['ssl-tls/edge-certificates', 'Minimum TLS Version', true],
    'Minimum TLS Version' => ['ssl-tls/edge-certificates', 'Minimum TLS Version', true],
    'HSTS (Strict-Transport-Security)' => ['ssl-tls/edge-certificates', 'HSTS', true],
    'HTTP → HTTPS Redirect' => ['ssl-tls/edge-certificates', 'Always Use HTTPS', true],
    'security.txt (RFC 9116)' => ['security/settings', 'security.txt settings', true],
    'Clickjacking Protection' => ['rules/settings', 'Add security headers', true],
    'X-Content-Type-Options' => ['rules/settings', 'Add security headers', true],
    'Content-Security-Policy (CSP)' => ['rules/overview', 'response header rules', true],
    'Referrer & Permissions Policy' => ['rules/overview', 'response header rules', true],
];

function getDb(): PDO
{
    $dataDir = getenv('WATCHDOG_DATA_DIR') ?: '/var/www/data';
    if(!is_writable($dataDir)) {
        die('SQLite folder unwritable, please sort');
    }
    $db = new PDO("sqlite:$dataDir/watchdog.sqlite");
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $db->exec("PRAGMA busy_timeout = 5000;");

    $db->exec("
        CREATE TABLE IF NOT EXISTS domains (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT UNIQUE NOT NULL,
            dkim_selector TEXT DEFAULT 'default',
            status TEXT DEFAULT 'pending',
            baseline_json TEXT,
            latest_json TEXT,
            last_checked DATETIME
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain_id INTEGER NOT NULL,
            diff_summary TEXT NOT NULL,
            acknowledged INTEGER DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(domain_id) REFERENCES domains(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS domain_groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    ");

    // Migration: add group_id to existing domains tables
    $cols = array_column($db->query("PRAGMA table_info(domains)")->fetchAll(), 'name');
    if (!in_array('group_id', $cols, true)) {
        $db->exec("ALTER TABLE domains ADD COLUMN group_id INTEGER REFERENCES domain_groups(id) ON DELETE SET NULL");
    }
    return $db;
}

function scoreToGrade(int $score): string
{
    return match (true) {
        $score >= 90 => "A",
        $score >= 80 => "B",
        $score >= 70 => "C",
        $score >= 60 => "D",
        default => "F",
    };
}

/**
 * Average the scores of a set of evaluated domains into one group score.
 * $audits is a list of ['domain' => string, 'id' => int, 'score' => int] rows.
 */
function summariseGroup(array $audits): array
{
    $scored = array_values(array_filter($audits, fn($a) => $a['score'] !== null));
    $count = count($audits);
    if (empty($scored)) {
        return ['score' => null, 'grade' => '-', 'count' => $count, 'low' => 0, 'worst' => null];
    }
    $scores = array_column($scored, 'score');
    $avg = (int) round(array_sum($scores) / count($scores));
    usort($scored, fn($a, $b) => $a['score'] <=> $b['score']);
    return [
        'score' => $avg,
        'grade' => scoreToGrade($avg),
        'count' => $count,
        'low' => count(array_filter($scores, fn($s) => $s < LOW_SCORE_THRESHOLD)),
        'worst' => $scored[0],
    ];
}

/**
 * Turn user input (a hostname or a pasted URL) into a bare lowercase domain, or null if it isn't one.
 */
function normaliseDomain(string $input): ?string
{
    $domain = preg_replace('#^[a-z][a-z0-9+.-]*://#i', '', trim($input));
    $domain = preg_replace('#[/?\#].*$#s', '', $domain);   // path, query, fragment
    $domain = preg_replace('#:\d+$#', '', $domain);        // port
    $domain = strtolower(rtrim($domain, '.'));
    // Accented domains need the intl extension, which the stock PHP image doesn't include
    if (preg_match('/[^\x00-\x7F]/', $domain) && function_exists('idn_to_ascii')) {
        $domain = idn_to_ascii($domain) ?: '';
    }
    $label = '[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?';
    // The last label can't be all digits, which also rules out IP addresses
    $valid = strlen($domain) <= 253 && preg_match("/^($label\.)+(?!\d+$)$label$/D", $domain) === 1;
    return $valid ? $domain : null;
}

function isValidDkimSelector(string $selector): bool
{
    $label = '[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?';
    return strlen($selector) <= 255 && preg_match("/^$label(\.$label)*$/iD", $selector) === 1;
}

/**
 * Parse a pasted list of domains. Each line holds one or more domains separated by commas,
 * semicolons or whitespace. A word without a dot after a domain is that domain's DKIM selector.
 * Returns ['domains' => [domain => selector or null], 'invalid' => [string, ...]].
 */
function parseDomainList(string $text): array
{
    $domains = [];
    $invalid = [];
    foreach (preg_split('/\R/', $text) as $line) {
        $current = null;   // domain on this line still waiting for a selector
        foreach (preg_split('/[\s,;]+/', $line, -1, PREG_SPLIT_NO_EMPTY) as $word) {
            $word = trim($word, "\"'");
            if ($word === '') {
                continue;
            }
            if ($current !== null && !str_contains($word, '.') && isValidDkimSelector($word)) {
                $domains[$current] = $word;
                $current = null;
                continue;
            }
            $current = normaliseDomain($word);
            if ($current === null) {
                $invalid[] = $word;
            } else {
                $domains[$current] ??= null;
            }
        }
    }
    return ['domains' => $domains, 'invalid' => array_values(array_unique($invalid))];
}

/**
 * DNS lookup that tells "no such record" ([]) apart from "the lookup failed" (null).
 * PHP returns false for timeouts and server failures; those get one retry.
 */
function dnsLookup(string $name, int $type, int $attempts = 2): ?array
{
    for ($i = 1; $i <= $attempts; $i++) {
        $records = @dns_get_record($name, $type);
        if ($records !== false) {
            return $records;
        }
        if ($i < $attempts) {
            usleep(300000);
        }
    }
    return null;
}

/** Reverse an IPv4 address for a DNSBL query (1.2.3.4 -> 4.3.2.1). */
function reverseIpv4(string $ip): string
{
    return implode('.', array_reverse(explode('.', $ip)));
}

/**
 * Query a DNS blocklist. Returns 'listed', 'clean' or 'error'.
 * Error answers (e.g. Spamhaus 127.255.255.x when queried via a public resolver,
 * SURBL/URIBL 127.0.0.1 when the resolver is blocked) are reported as 'error' so
 * they never count as a listing.
 */
function queryDnsbl(string $query, array $errorCodes = []): array
{
    $records = dnsLookup($query, DNS_A, 1);
    if ($records === null) {
        return ['result' => 'error', 'codes' => []];
    }
    $ips = array_values(array_filter(array_column($records, 'ip')));
    if (empty($ips)) {
        return ['result' => 'clean', 'codes' => []];
    }
    foreach ($ips as $ip) {
        if (str_starts_with($ip, '127.255.255.') || in_array($ip, $errorCodes, true)) {
            return ['result' => 'error', 'codes' => $ips];
        }
    }
    return ['result' => 'listed', 'codes' => $ips];
}

/**
 * Check the domain and its web/mail server IPs against public blocklists.
 * Set SPAMHAUS_DQS_KEY (free for low-volume use) so Spamhaus answers even when
 * the container's DNS goes via a public resolver such as 1.1.1.1 or 8.8.8.8.
 */
function gatherReputation(string $domain, array $aRecords, array $mxRecords): array
{
    $dqsKey = trim((string) getenv('SPAMHAUS_DQS_KEY'));
    $dbl = $dqsKey !== '' ? "$dqsKey.dbl.dq.spamhaus.net" : 'dbl.spamhaus.org';
    $zen = $dqsKey !== '' ? "$dqsKey.zen.dq.spamhaus.net" : 'zen.spamhaus.org';

    // name => [zone, extra error codes, test entry that the list always reports as listed]
    $domainLists = [
        'Spamhaus DBL' => [$dbl, [], 'dbltest.com'],
        'SURBL' => ['multi.surbl.org', ['127.0.0.1'], 'test.surbl.org'],
        'URIBL' => ['multi.uribl.com', ['127.0.0.1'], 'test.uribl.com'],
    ];
    $ipLists = [
        'Spamhaus ZEN' => [$zen, [], '2.0.0.127'],
        'SpamCop' => ['bl.spamcop.net', [], '2.0.0.127'],
    ];

    // A list only counts if its test entry answers as listed. Otherwise DNS is
    // broken or the list refuses us, and "no answer" must not read as "clean".
    $reachable = function (string $zone, array $errors, string $testEntry): bool {
        return queryDnsbl("$testEntry.$zone", $errors)['result'] === 'listed';
    };
    $unreachable = ['result' => 'error', 'codes' => []];

    $checks = [];
    foreach ($domainLists as $name => [$zone, $errors, $test]) {
        $r = $reachable($zone, $errors, $test) ? queryDnsbl("$domain.$zone", $errors) : $unreachable;
        $checks[] = ['list' => $name, 'target' => $domain] + $r;
    }

    // Web server IPs plus the IPs of each MX host (public IPv4 only)
    $ips = array_column($aRecords, 'ip');
    $ipsComplete = true;
    foreach (array_slice(array_column($mxRecords, 'target'), 0, 5) as $mxHost) {
        $mxIps = dnsLookup($mxHost, DNS_A);
        $ipsComplete = $ipsComplete && $mxIps !== null;
        foreach ($mxIps ?? [] as $rec) {
            $ips[] = $rec['ip'] ?? '';
        }
    }
    $ips = array_values(array_unique(array_filter(
        $ips,
        fn($ip) => filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE),
    )));
    sort($ips);
    if (!empty($ips)) {
        foreach ($ipLists as $name => [$zone, $errors, $test]) {
            $ok = $reachable($zone, $errors, $test);
            foreach (array_slice($ips, 0, 10) as $ip) {
                $r = $ok ? queryDnsbl(reverseIpv4($ip) . ".$zone", $errors) : $unreachable;
                $checks[] = ['list' => $name, 'target' => $ip] + $r;
            }
        }
    }

    $listedOn = [];
    foreach ($checks as $c) {
        if ($c['result'] === 'listed') {
            $listedOn[] = "{$c['list']}: {$c['target']}";
        }
    }
    sort($listedOn);

    return [
        'listed_on' => $listedOn,
        'checks' => $checks,
        'ips_complete' => $ipsComplete, // false when a mail server's IP could not be looked up
    ];
}

/** Count the DNS lookups an SPF record needs, or null if any part of it could not be fetched. */
function countSpfLookups(string $domain, int $depth = 0): ?int
{
    if ($depth > 10) {
        return 11; // Short-circuit once over the RFC 7208 limit
    }
    $txt = dnsLookup($domain, DNS_TXT);
    if ($txt === null) {
        return null;
    }
    $spf = '';
    foreach ($txt as $r) {
        if (isset($r['txt']) && str_starts_with(strtolower($r['txt']), 'v=spf1')) {
            $spf = $r['txt'];
            break;
        }
    }
    if ($spf === '') {
        return 0;
    }

    $lookups = 0;
    foreach (preg_split('/\s+/', trim($spf)) as $part) {
        $mech = ltrim(strtolower($part), '+-~?');
        if (preg_match('/^(include|redirect)[:=](.+)$/', $mech, $m)) {
            $nested = countSpfLookups($m[2], $depth + 1);
            if ($nested === null) {
                return null;
            }
            $lookups += 1 + $nested;
        } elseif (preg_match('/^(a|mx|ptr|exists)(:|\/|$)/', $mech)) {
            $lookups += 1;
        }
        if ($lookups > 10) {
            return $lookups;
        }
    }
    return $lookups;
}

/**
 * Fetch several URLs in parallel. $requests is key => [url, curl options].
 * Requests that get no usable answer are retried once (except the whois.is fallback);
 * a 429 waits out rdap.org's limit of 10 requests per 10 seconds first.
 * Returns key => ['code', 'redirect', 'body', 'error']; code is 0 if nothing answered.
 */
function fetchUrls(array $requests): array
{
    $results = [];
    $pending = $requests;
    for ($attempt = 1; $attempt <= 2 && !empty($pending); $attempt++) {
        $mh = curl_multi_init();
        $handles = [];
        foreach ($pending as $key => [$url, $options]) {
            $handles[$key] = curl_init($url);
            curl_setopt_array($handles[$key], $options + [CURLOPT_RETURNTRANSFER => true]);
            curl_multi_add_handle($mh, $handles[$key]);
        }
        do {
            $status = curl_multi_exec($mh, $active);
            if ($active) {
                curl_multi_select($mh);
            }
        } while ($active && $status === CURLM_OK);

        $errors = [];
        while ($info = curl_multi_info_read($mh)) {
            $errors[array_search($info['handle'], $handles, true)] = $info['result'];
        }
        $rateLimited = false;
        foreach ($handles as $key => $ch) {
            $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $errno = $errors[$key] ?? CURLE_OK;
            $results[$key] = [
                'code' => $code,
                'redirect' => curl_getinfo($ch, CURLINFO_REDIRECT_URL), // false when there is none, as in stored baselines
                'body' => (string) curl_multi_getcontent($ch),
                'error' => $errno !== CURLE_OK ? (string) curl_strerror($errno) : '',
            ];
            $retry = ($code === 0 && $key !== 'whois') || ($key === 'rdap' && ($code === 429 || $code >= 500));
            $rateLimited = $rateLimited || ($retry && $code === 429);
            if (!$retry) {
                unset($pending[$key]);
            }
            curl_multi_remove_handle($mh, $ch);
        }
        curl_multi_close($mh);
        if ($attempt < 2 && !empty($pending)) {
            sleep($rateLimited ? 10 : 1);
        }
    }
    return $results;
}

/**
 * Build a ClientHello offering one TLS version (1.2 or older) with a broad set of ciphers.
 * Written by hand because current OpenSSL builds may refuse to offer TLS 1.0/1.1 themselves,
 * which would look the same as the server refusing them.
 */
function buildClientHello(string $host, int $version): string
{
    $ciphers = pack(
        'n*',
        0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009E, 0x009F,         // ECDHE/DHE GCM and ChaCha20 (1.2 only)
        0xC023, 0xC027, 0xC024, 0xC028, 0x009C, 0x009D, 0x003C, 0x003D,         // CBC-SHA2 and RSA GCM (1.2 only)
        0xC009, 0xC013, 0xC00A, 0xC014, 0x0033, 0x0039, 0x002F, 0x0035,         // AES-CBC-SHA (any version)
        0xC008, 0xC012, 0x0016, 0x000A, 0xC007, 0xC011, 0x0005, 0x0004,         // 3DES and RC4 (any version)
        0x00FF,                                                                 // secure renegotiation supported
    );
    $extension = fn(int $type, string $body): string => pack('nn', $type, strlen($body)) . $body;
    $list = fn(string $items): string => pack('n', strlen($items)) . $items;

    $extensions = $extension(0, $list("\x00" . $list($host)))                    // server name
        . $extension(10, $list(pack('n*', 0x001D, 0x0017, 0x0018, 0x0019)))     // X25519, P-256, P-384, P-521
        . $extension(11, "\x01\x00");                                           // uncompressed points
    if ($version >= 0x0303) {
        $extensions .= $extension(13, $list(pack(
            'n*', 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
        )));                                                                    // signature algorithms
    }
    $hello = pack('n', $version) . random_bytes(32) . "\x00" . $list($ciphers) . "\x01\x00" . $list($extensions);
    $handshake = "\x01" . substr(pack('N', strlen($hello)), 1) . $hello;
    return "\x16\x03\x01" . $list($handshake);
}

/**
 * Offer a server exactly one TLS version. Returns 'accepted', 'refused', 'dropped' (it hung up
 * or sent an unrelated error instead of answering) or 'error' (no connection, or no reply in time).
 */
function offerTlsVersion(string $host, int $version, int $port = 443): string
{
    $timeout = 4;
    $socket = @stream_socket_client("tcp://$host:$port", $errno, $errstr, $timeout);
    if (!$socket) {
        return 'error';
    }
    stream_set_timeout($socket, $timeout);
    $read = function (int $length) use ($socket): ?string {
        $data = '';
        while (strlen($data) < $length) {
            $chunk = @fread($socket, $length - strlen($data));
            if ($chunk === false || $chunk === '') {
                return null;
            }
            $data .= $chunk;
        }
        return $data;
    };

    try {
        if (@fwrite($socket, buildClientHello($host, $version)) === false) {
            return 'dropped';
        }
        // A few warnings may come before the real answer
        for ($i = 0; $i < 5; $i++) {
            $header = $read(5);
            $type = $header === null ? 0 : ord($header[0]);
            if ($type === 0x16 && ($hello = $read(6)) !== null) {
                // ServerHello: type, 3 length bytes, then the version the server picked
                if ($hello[0] !== "\x02") {
                    return 'dropped';
                }
                return unpack('n', $hello, 4)[1] === $version ? 'accepted' : 'refused';
            }
            if ($type === 0x15 && ($alert = $read(2)) !== null) {
                if ($alert[0] === "\x01" && $alert[1] !== "\x00") {
                    continue;
                }
                // handshake_failure, protocol_version, insufficient_security
                return in_array(ord($alert[1]), [40, 70, 71], true) ? 'refused' : 'dropped';
            }
            return stream_get_meta_data($socket)['timed_out'] ? 'error' : 'dropped';
        }
        return 'dropped';
    } finally {
        fclose($socket);
    }
}

/**
 * Which TLS versions does the server accept? Returns version => 'accepted', 'refused',
 * or null when that could not be established.
 */
function probeTlsVersions(string $host, int $port = 443): array
{
    $results = [];
    foreach (PROBED_TLS_VERSIONS as $name => $version) {
        $result = offerTlsVersion($host, $version, $port);
        if ($result === 'dropped' || $result === 'error') {
            sleep(1);
            $result = offerTlsVersion($host, $version, $port);
        }
        if ($result === 'dropped') {
            // Some servers (IIS for one) refuse a version by hanging up. Only believe that
            // if the server still completes a normal connection right afterwards.
            $context = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]);
            $control = @stream_socket_client("ssl://$host:$port", $errno, $errstr, 8, STREAM_CLIENT_CONNECT, $context);
            if ($control) {
                fclose($control);
                $result = 'refused';
            }
        }
        $results[$name] = in_array($result, ['accepted', 'refused'], true) ? $result : null;
    }
    return $results;
}

/** Can this server reach the internet at all? Tells "the site is down" apart from "we are offline". */
function watchdogIsOnline(): bool
{
    foreach (['www.cloudflare.com', 'www.google.com'] as $host) {
        $socket = @stream_socket_client("tcp://$host:443", $errno, $errstr, 4);
        if ($socket) {
            fclose($socket);
            return true;
        }
    }
    return false;
}

/** A date from a lookup response as Y-m-d, or null if it isn't one. */
function parseLookupDate(mixed $value): ?string
{
    $time = is_string($value) && $value !== '' ? strtotime($value) : false;
    return $time ? date('Y-m-d', $time) : null;
}

/** Registration details from a registry's RDAP response. Only holds the fields the registry publishes. */
function parseRdap(string $body): array
{
    $rdap = json_decode($body, true);
    if (!is_array($rdap)) {
        return [];
    }
    $found = [];
    $fields = ['expiration' => 'expires_at', 'registration' => 'created_at'];
    foreach (is_array($rdap['events'] ?? null) ? $rdap['events'] : [] as $event) {
        $field = $fields[is_string($event['eventAction'] ?? null) ? $event['eventAction'] : ''] ?? null;
        if ($field !== null) {
            $found[$field] ??= parseLookupDate($event['eventDate'] ?? null);
        }
    }
    foreach (is_array($rdap['entities'] ?? null) ? $rdap['entities'] : [] as $entity) {
        if (!in_array('registrar', (array) ($entity['roles'] ?? []), true)) {
            continue;
        }
        // jCard: ["vcard", [["fn", {}, "text", "Registrar name"], ...]]
        $properties = $entity['vcardArray'][1] ?? null;
        foreach (is_array($properties) ? $properties : [] as $property) {
            if (($property[0] ?? '') === 'fn' && is_string($property[3] ?? null)) {
                $found['registrar'] ??= trim($property[3]) ?: null;
            }
        }
    }
    return array_filter($found);
}

/**
 * Registration details from whois.is, or an empty array if it can't help for any reason.
 * Its answers can be stored copies, so fillGaps() decides whether to trust the expiry date.
 */
function whoisFallback(string $domain): array
{
    static $unavailable = false; // once it fails, the daily run stops asking instead of waiting on every domain
    if (WHOIS_FALLBACK_URL === '' || $unavailable) {
        return [];
    }
    $response = fetchUrls(["whois" => [
        WHOIS_FALLBACK_URL . rawurlencode($domain) . "?format=json",
        [CURLOPT_USERAGENT => "DomainWatchdog/2.0", CURLOPT_CONNECTTIMEOUT => 4, CURLOPT_TIMEOUT => 10],
    ]])["whois"];
    if ($response["code"] === 0 || $response["code"] === 429 || $response["code"] >= 500) {
        $unavailable = true;
    }
    $data = $response["code"] === 200 ? json_decode($response["body"], true) : null;
    $reg = $data["registration"] ?? null;
    if (!is_array($reg) || ($reg["registered"] ?? false) !== true || ($data["domain"] ?? null) !== $domain) {
        return [];
    }
    $expiresAt = parseLookupDate($reg["expiresAt"] ?? null);
    return array_filter([
        // A past date on a domain that is still registered means the copy is out of date
        "expires_at" => $expiresAt >= date("Y-m-d") ? $expiresAt : null,
        "created_at" => parseLookupDate($reg["createdAt"] ?? null),
        "registrar" => is_string($reg["registrar"] ?? null) ? trim($reg["registrar"]) : null,
    ]);
}

/**
 * Take a snapshot of a domain. Parts that could not be fetched are listed in
 * 'unverified'; pass the result through fillGaps() before storing or comparing it.
 */
function gatherState(PDO $db, string $domain, string $dkimSelector, int $domainId): array
{
    $ua = "Mozilla/5.0 (compatible; DomainWatchdog/2.0)";

    // Parts we failed to fetch, as opposed to parts that are genuinely empty
    $unverified = [];
    $lookup = function (string $part, string $name, int $type) use (&$unverified): array {
        $records = dnsLookup($name, $type);
        if ($records === null) {
            $unverified[] = $part;
        }
        return $records ?? [];
    };

    // 1. DNS & Email Security Records
    $dns = [];
    $types = [
        "A" => DNS_A,
        "AAAA" => DNS_AAAA,
        "MX" => DNS_MX,
        "NS" => DNS_NS,
        "CAA" => DNS_CAA,
    ];
    foreach ($types as $name => $type) {
        $res = $lookup("dns.$name", $domain, $type);
        foreach ($res as &$r) {
            unset($r["ttl"]);
        }
        unset($r);
        sort($res);
        $dns[$name] = $res;
    }

    // DNSSEC (DS record check via DNS_ANY or raw query fallback)
    $ds = defined("DNS_DS") ? $lookup("dns.DNSSEC_DS", $domain, DNS_DS) : [];
    foreach ($ds as &$r) {
        unset($r["ttl"]);
    }
    unset($r);
    $dns["DNSSEC_DS"] = $ds;

    // TXT-based Email Security
    $txt = $lookup("dns.SPF", $domain, DNS_TXT);
    $dns["SPF"] = array_values(
        array_filter(
            array_column($txt, "txt"),
            fn($t) => str_starts_with(strtolower($t), "v=spf1"),
        ),
    );

    $spfLookups = in_array("dns.SPF", $unverified, true)
        ? null
        : (!empty($dns["SPF"]) ? countSpfLookups($domain) : 0);
    if ($spfLookups === null) {
        $unverified[] = "dns.SPF_LOOKUPS";
    }
    $dns["SPF_LOOKUPS"] = $spfLookups ?? 0;

    $dns["DMARC"] = array_column(
        $lookup("dns.DMARC", "_dmarc.$domain", DNS_TXT),
        "txt",
    );
    $dkimFailed = false;
    $fetchDkim = function (string $selector) use ($domain, &$dkimFailed): array {
        // Query TXT and CNAME in a single call
        $records = dnsLookup("{$selector}._domainkey.$domain", DNS_TXT | DNS_CNAME);
        if ($records === null) {
            $dkimFailed = true;
        }
        $found = [];
        foreach ($records ?? [] as $r) {
            if (($r["type"] ?? "") === "TXT" && !empty($r["txt"])) {
                $found[] = $r["txt"];
            } elseif (($r["type"] ?? "") === "CNAME" && !empty($r["target"])) {
                $found[] = "CNAME -> " . $r["target"];
            }
        }
        return $found;
    };

    $dns["DKIM"] = $fetchDkim($dkimSelector);

    // Only auto-discover if using the default placeholder selector
    if (empty($dns["DKIM"]) && !$dkimFailed && ($dkimSelector === "default" || $dkimSelector === "")) {
        // Prioritize selectors based on detected MX records to find a match on the 1st try
        $mxTargets = strtolower(implode(" ", array_column($dns["MX"], "target")));
        $priority = [];
        if (str_contains($mxTargets, "google")) $priority[] = "google";
        if (str_contains($mxTargets, "outlook")) $priority[] = "selector1";
        if (str_contains($mxTargets, "mailgun")) array_push($priority, "pdk1", "k1", "smtp", "mg");
        if (str_contains($mxTargets, "zoho")) array_push($priority, "zoho", "zmail");
        if (str_contains($mxTargets, "protonmail")) $priority[] = "protonmail";

        $commonSelectors = array_unique(array_merge($priority, [
            "google", "selector1", "selector2",           // Workspace & M365
            "pdk1", "pdk2", "smtp", "mg",                 // Mailgun
            "k1", "k2", "k3", "mte1", "mte2",             // Mailchimp / Mandrill
            "s1", "s2", "hs1", "hs2",                     // SendGrid / HubSpot / Salesforce
            "brevo1", "brevo2", "mail",                   // Brevo
            "zoho", "zmail", "protonmail", "sig1",        // Zoho / Proton / iCloud
            "dkim", "privateemail", "purelymail1"         // Generic / Hosting
        ]));

        foreach ($commonSelectors as $testDkim) {
            if ($testDkim === $dkimSelector) {
                continue;
            }
            $found = $fetchDkim($testDkim);
            if (!empty($found)) {
                $dns["DKIM"] = $found;
                $db->prepare("UPDATE domains SET dkim_selector = ? WHERE id = ?")
                    ->execute([$testDkim, $domainId]);
                break;
            }
        }
    }

    if (empty($dns["DKIM"]) && $dkimFailed) {
        $unverified[] = "dns.DKIM";
    }

    $dns["MTA_STS"] = array_column(
        $lookup("dns.MTA_STS", "_mta-sts.$domain", DNS_TXT),
        "txt",
    );
    $dns["TLS_RPT"] = array_column(
        $lookup("dns.TLS_RPT", "_smtp._tls.$domain", DNS_TXT),
        "txt",
    );
    $dns["BIMI"] = array_column(
        $lookup("dns.BIMI", "default._bimi.$domain", DNS_TXT),
        "txt",
    );

    // 2. SSL / TLS Details
    $context = stream_context_create([
        "ssl" => ["capture_peer_cert" => true, "verify_peer" => false],
    ]);
    for ($attempt = 1; $attempt <= 2; $attempt++) {
        $client = @stream_socket_client(
            "ssl://{$domain}:443",
            $errno,
            $errstr,
            8,
            STREAM_CLIENT_CONNECT,
            $context,
        );
        if ($client) {
            break;
        }
        if ($attempt < 2) {
            sleep(1);
        }
    }
    if ($client) {
        $params = stream_context_get_params($client);
        $meta = stream_get_meta_data($client);
        $cert = openssl_x509_parse(
            $params["options"]["ssl"]["peer_certificate"],
        );
        fclose($client);

        $validToTs = $cert["validTo_time_t"] ?? 0;
        $daysLeft = $validToTs ? (int) floor(($validToTs - time()) / 86400) : 0;

        $ssl = [
            "issuer" => $cert["issuer"]["O"] ?? "Unknown",
            "valid_from" => date("Y-m-d", $cert["validFrom_time_t"]),
            "valid_to" => date("Y-m-d", $validToTs),
            "days_left" => $daysLeft,
            "tls_protocol" => $meta["crypto"]["protocol"] ?? "Unknown",
            "cipher" => $meta["crypto"]["cipher_name"] ?? "Unknown",
        ];
    } else {
        $ssl = ["error" => "SSL Failed: " . ($errstr ?: "no TLS connection on port 443")];
    }

    // Accepted TLS versions. Anything not established is left out and listed as unverified.
    $tls = [];
    $probed = isset($ssl["error"]) ? array_fill_keys(array_keys(PROBED_TLS_VERSIONS), null) : probeTlsVersions($domain);
    foreach ($probed as $version => $result) {
        if ($result === null) {
            $unverified[] = "tls.$version";
        } else {
            $tls["TLS $version"] = $result;
        }
    }

    // 3, 4 & 5. Parallel HTTP, HTTPS, security.txt and registration (RDAP) checks
    $headOnly = [CURLOPT_NOBODY => true, CURLOPT_USERAGENT => $ua];
    $responses = fetchUrls([
        "http" => ["http://$domain", $headOnly + [CURLOPT_HEADER => true, CURLOPT_TIMEOUT => 6]],
        "https" => ["https://$domain", $headOnly + [CURLOPT_HEADER => true, CURLOPT_TIMEOUT => 8]],
        "sec" => [
            "https://$domain/.well-known/security.txt",
            $headOnly + [CURLOPT_FOLLOWLOCATION => true, CURLOPT_TIMEOUT => 5],
        ],
        "rdap" => [
            "https://rdap.org/domain/" . urlencode($domain),
            [CURLOPT_USERAGENT => $ua, CURLOPT_FOLLOWLOCATION => true, CURLOPT_TIMEOUT => 10],
        ],
    ]);
    $httpCode = $responses["http"]["code"];
    $httpsCode = $responses["https"]["code"];
    $response = $responses["https"]["body"];
    $secTxtCode = $responses["sec"]["code"];
    if ($secTxtCode === 0 || $secTxtCode === 429 || $secTxtCode >= 500) {
        $unverified[] = "web.security_txt";
    }

    // Nothing answered: if this server is offline, that says nothing about the domain
    if ((isset($ssl["error"]) || $httpCode === 0 || $httpsCode === 0) && !watchdogIsOnline()) {
        if (isset($ssl["error"])) $unverified[] = "ssl";
        if ($httpCode === 0) $unverified[] = "web.http";
        if ($httpsCode === 0) $unverified[] = "web.https";
    }

    $registration = $responses["rdap"]["code"] === 200 ? parseRdap($responses["rdap"]["body"]) : [];
    // Subdomains have no registration (or nameservers) of their own, so there is nothing to ask about
    if (empty($registration["expires_at"]) && !empty($dns["NS"])) {
        $fallback = whoisFallback($domain);
        $registration += $fallback;
        if (!empty($fallback["expires_at"])) {
            $registration["expires_via"] = "whois.is";
        }
    }
    if (!empty($registration["expires_at"])) {
        $registration["days_left"] = (int) floor((strtotime($registration["expires_at"]) - time()) / 86400);
    }

    // Registries don't un-publish expiry dates, so a missing one is always a lookup problem
    if (empty($registration["expires_at"])) {
        $unverified[] = "registration";
    }

    $headers = [];
    if ($response !== "") {
        $watch = [
            "server",
            "strict-transport-security",
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "referrer-policy",
            "permissions-policy",
            "location",
        ];
        foreach (explode("\r\n", $response) as $line) {
            if (str_contains($line, ":")) {
                [$k, $v] = explode(":", $line, 2);
                $lk = strtolower(trim($k));
                if (in_array($lk, $watch, true)) {
                    $val = trim($v);
                    if ($lk === "content-security-policy") {
                        $val = preg_replace(
                            "/'nonce-[A-Za-z0-9+\/=_-]+'/",
                            "'nonce-DYNAMIC'",
                            $val,
                        );
                    }
                    $headers[$lk] = $val;
                }
            }
        }
        ksort($headers);
    }

    // 6. Blocklist reputation (domain + web/mail server IPs)
    $reputation = gatherReputation($domain, $dns["A"], $dns["MX"]);

    return [
        "dns" => $dns,
        "ssl" => $ssl,
        "tls" => $tls,
        "registration" => $registration,
        "reputation" => $reputation,
        "web" => [
            "http_status" => $httpCode,
            "http_redirect" => $responses["http"]["redirect"],
            "status_code" => $httpsCode,
            "redirect" => $responses["https"]["redirect"],
            "security_txt" => $secTxtCode === 200,
            "headers" => $headers,
            "https_error" => $responses["https"]["error"],
        ],
        "unverified" => $unverified,
    ];
}

/**
 * Link to the Cloudflare dashboard page that fixes a check, or null if Cloudflare can't fix it.
 * The nameservers show the domain is a Cloudflare zone; the server header shows its traffic is proxied
 * (while HTTPS is down that header is only the last known value, so it isn't relied on).
 */
function cloudflareFix(array $state, string $domain, string $check): ?array
{
    if ($domain === "" || !isset(CLOUDFLARE_FIXES[$check])) {
        return null;
    }
    [$page, $label, $needsProxy] = CLOUDFLARE_FIXES[$check];
    $nameservers = implode(" ", array_column($state["dns"]["NS"] ?? [], "target"));
    $onCloudflare = preg_match('/\.(ns\.cloudflare\.com|foundationdns\.(com|net|org))(\s|$)/i', $nameservers);
    $proxied = empty($state["ssl"]["error"]) && strtolower($state["web"]["headers"]["server"] ?? "") === "cloudflare";
    if (!$onCloudflare || ($needsProxy && !$proxied)) {
        return null;
    }
    // Cloudflare fills in :account after sign-in
    return [
        "label" => $label,
        "url" => "https://dash.cloudflare.com/?to=/:account/" . rawurlencode($domain) . "/$page",
    ];
}

function evaluateDomainHealth(array $state, string $domain = ""): array
{
    $checks = [];
    $earned = 0;
    $max = 0;

    $addCheck = function (
        string $category,
        string $name,
        string $status,
        int $points,
        int $maxPoints,
        string $value,
        string $recommendation = "",
    ) use (&$checks, &$earned, &$max, $state, $domain) {
        $earned += $points;
        $max += $maxPoints;
        $checks[] = [
            "category" => $category,
            "name" => $name,
            "status" => $status, // pass, warn, fail
            "points" => $points,
            "max_points" => $maxPoints,
            "value" => $value,
            "recommendation" => $recommendation,
            // Nothing to fix on a pass, or when the result couldn't be verified (0 points available)
            "fix" => $points < $maxPoints ? cloudflareFix($state, $domain, $name) : null,
        ];
    };

    $dns = $state["dns"] ?? [];
    $ssl = $state["ssl"] ?? [];
    $web = $state["web"] ?? [];
    $hdrs = $web["headers"] ?? [];

    // --- EMAIL SECURITY ---
    $spf = $dns["SPF"][0] ?? "";
    if ($spf && str_contains($spf, "-all")) {
        $addCheck("Email Security", "SPF Record", "pass", 10, 10, $spf);
    } elseif ($spf) {
        $addCheck(
            "Email Security",
            "SPF Record",
            "warn",
            6,
            10,
            $spf,
            "Change softfail (~all) or neutral (?all) to strict fail (-all) once all legitimate mail senders are included.",
        );
    } else {
        $addCheck(
            "Email Security",
            "SPF Record",
            "fail",
            0,
            10,
            "Missing",
            'Add a TXT record starting with "v=spf1 ... -all" to authorize legitimate sending servers.',
        );
    }

    $dmarc = $dns["DMARC"][0] ?? "";
    if ($dmarc && str_contains($dmarc, "p=reject")) {
        $addCheck("Email Security", "DMARC Policy", "pass", 10, 10, $dmarc);
    } elseif ($dmarc && str_contains($dmarc, "p=quarantine")) {
        $addCheck(
            "Email Security",
            "DMARC Policy",
            "warn",
            7,
            10,
            $dmarc,
            "Upgrade DMARC policy from p=quarantine to p=reject for maximum anti-spoofing protection.",
        );
    } elseif ($dmarc) {
        $addCheck(
            "Email Security",
            "DMARC Policy",
            "warn",
            4,
            10,
            $dmarc,
            "Your DMARC record is in monitoring mode (p=none). Move to p=quarantine or p=reject to block spoofed emails.",
        );
    } else {
        $addCheck(
            "Email Security",
            "DMARC Policy",
            "fail",
            0,
            10,
            "Missing",
            'Publish a _dmarc TXT record (e.g., "v=DMARC1; p=reject; rua=mailto:dmarc@' .
                ($domain ?: "yourdomain.com") .
                '").',
        );
    }

    if (!empty($dns["DKIM"])) {
        $addCheck(
            "Email Security",
            "DKIM Public Key",
            "pass",
            7,
            7,
            "Configured",
        );
    } else {
        $addCheck(
            "Email Security",
            "DKIM Public Key",
            "fail",
            0,
            7,
            "Not found for selector",
            "Verify your DKIM selector in settings or publish a DKIM TXT record at <selector>._domainkey.",
        );
    }

    if (!empty($dns["MTA_STS"])) {
        $addCheck(
            "Email Security",
            "MTA-STS Policy",
            "pass",
            4,
            4,
            $dns["MTA_STS"][0],
        );
    } else {
        $addCheck(
            "Email Security",
            "MTA-STS Policy",
            "warn",
            0,
            4,
            "Missing",
            "Add a _mta-sts TXT record and host a policy file to enforce encrypted TLS delivery for incoming email.",
        );
    }

    if (!empty($dns["TLS_RPT"])) {
        $addCheck(
            "Email Security",
            "SMTP TLS Reporting",
            "pass",
            4,
            4,
            $dns["TLS_RPT"][0],
        );
    } else {
        $addCheck(
            "Email Security",
            "SMTP TLS Reporting",
            "warn",
            0,
            4,
            "Missing",
            "Add a _smtp._tls TXT record (v=TLSRPTv1; rua=mailto:...) to receive reports on email encryption failures.",
        );
    }

    // --- EMAIL SECURITY: SPF 10-Lookup Check ---
    $spfLookups = $dns["SPF_LOOKUPS"] ?? 0;
    if (!empty($dns["SPF"])) {
        if ($spfLookups <= 10) {
            $addCheck("Email Security", "SPF DNS Lookup Limit", "pass", 4, 4, "$spfLookups / 10 lookups used");
        } else {
            $addCheck(
                "Email Security",
                "SPF DNS Lookup Limit",
                "fail",
                0,
                4,
                "Exceeded ($spfLookups+ / 10 max)",
                "Flatten your SPF record or remove unused include: mechanisms; exceeding 10 DNS lookups causes a permanent SPF PermError."
            );
        }
    }

    // --- DOMAIN REGISTRATION (RDAP) ---
    $reg = $state["registration"] ?? [];
    if (!empty($reg["expires_at"])) {
        $regDays = $reg["days_left"] ?? 0;
        $via = isset($reg["expires_via"]) ? ", via {$reg['expires_via']}" : "";
        if ($regDays > 60) {
            $addCheck("DNS Infrastructure", "Domain Registration", "pass", 6, 6, "Valid ({$regDays} days left, expires {$reg['expires_at']}{$via})");
        } elseif ($regDays > 21) {
            $addCheck(
                "DNS Infrastructure",
                "Domain Registration",
                "warn",
                3,
                6,
                "Expiring soon ({$regDays} days left, {$reg['expires_at']}{$via})",
                "Verify auto-renewal is enabled at your domain registrar."
            );
        } else {
            $addCheck(
                "DNS Infrastructure",
                "Domain Registration",
                "fail",
                0,
                6,
                "Critical: {$regDays} days left ({$reg['expires_at']}{$via})",
                "Renew your domain registration immediately to prevent domain expiration and hijacking."
            );
        }
    }

    // --- WEB & HEADERS: Improved HSTS + security.txt + Server Header ---
    // (Replace your existing HSTS check with this stronger version)
    $hsts = $hdrs["strict-transport-security"] ?? "";
    if ($hsts !== "") {
        preg_match('/max-age=(\d+)/i', $hsts, $m);
        $maxAge = (int) ($m[1] ?? 0);
        if ($maxAge >= 15552000) {
            $addCheck("Web & Headers", "HSTS (Strict-Transport-Security)", "pass", 4, 4, $hsts);
        } else {
            $addCheck(
                "Web & Headers",
                "HSTS (Strict-Transport-Security)",
                "warn",
                2,
                4,
                $hsts,
                "Increase HSTS max-age to at least 15552000 seconds (180 days) for full protection."
            );
        }
    } else {
        $addCheck(
            "Web & Headers",
            "HSTS (Strict-Transport-Security)",
            "warn",
            0,
            4,
            "Missing",
            'Add "Strict-Transport-Security: max-age=15552000; includeSubDomains" to prevent protocol downgrade attacks.'
        );
    }

    // security.txt (already fetched in gatherState)
    if (!empty($web["security_txt"])) {
        $addCheck("Web & Headers", "security.txt (RFC 9116)", "pass", 2, 2, "Present (/.well-known/security.txt)");
    } else {
        $addCheck(
            "Web & Headers",
            "security.txt (RFC 9116)",
            "warn",
            0,
            2,
            "Missing",
            "Publish a /.well-known/security.txt file with security contact details so researchers can report vulnerabilities."
        );
    }

    // Server version disclosure (already fetched in $hdrs["server"])
    $serverHdr = $hdrs["server"] ?? "";
    if ($serverHdr === "" || !preg_match('/\/\d+\.\d+/', $serverHdr)) {
        $addCheck("Web & Headers", "Server Banner Disclosure", "pass", 2, 2, $serverHdr !== "" ? $serverHdr : "Hidden");
    } else {
        $addCheck(
            "Web & Headers",
            "Server Banner Disclosure",
            "warn",
            0,
            2,
            $serverHdr,
            "Hide exact web server version numbers (e.g., set 'server_tokens off;' in Nginx or 'ServerTokens Prod' in Apache)."
        );
    }

    // --- SSL / TLS ---
    if (!empty($ssl["error"])) {
        $addCheck(
            "SSL / TLS",
            "HTTPS Certificate",
            "fail",
            0,
            15,
            $ssl["error"],
            'Ensure port 443 is open and a valid TLS certificate (e.g., Let\'s Encrypt) is installed.',
        );
        $addCheck(
            "SSL / TLS",
            "TLS Protocol Version",
            "fail",
            0,
            10,
            "Unavailable",
            "Fix HTTPS connectivity first.",
        );
    } else {
        $days = $ssl["days_left"] ?? 0;
        if ($days > 30) {
            $addCheck(
                "SSL / TLS",
                "Certificate Validity",
                "pass",
                15,
                15,
                "Valid ({$days} days left, expires {$ssl["valid_to"]})",
            );
        } elseif ($days > 14) {
            $addCheck(
                "SSL / TLS",
                "Certificate Validity",
                "warn",
                8,
                15,
                "Expiring soon ({$days} days left)",
                "Check your auto-renewal cron/Certbot configuration to ensure timely renewal.",
            );
        } else {
            $addCheck(
                "SSL / TLS",
                "Certificate Validity",
                "fail",
                0,
                15,
                "Critical: {$days} days left",
                "Renew your SSL certificate immediately to avoid browser security warnings.",
            );
        }
        $proto = $ssl["tls_protocol"] ?? "";
        if (str_contains($proto, "1.3") || str_contains($proto, "1.2")) {
            $addCheck(
                "SSL / TLS",
                "TLS Protocol Version",
                "pass",
                10,
                10,
                "$proto ({$ssl["cipher"]})",
            );
        } else {
            $addCheck(
                "SSL / TLS",
                "TLS Protocol Version",
                "fail",
                0,
                10,
                $proto ?: "Legacy/Unknown",
                "Disable TLS 1.0/1.1 on your web server and enforce TLS 1.2 and TLS 1.3.",
            );
        }
    }
    // Only scored when a snapshot includes the version probes (older snapshots are skipped)
    if (isset($state["tls"]) && empty($ssl["error"])) {
        $tooOld = array_filter(
            array_map("strval", array_keys(PROBED_TLS_VERSIONS)),
            fn($v) => version_compare($v, MIN_TLS_VERSION, "<"),
        );
        $accepted = array_filter($tooOld, fn($v) => ($state["tls"]["TLS $v"] ?? "") === "accepted");
        $unknown = array_filter($tooOld, fn($v) => !isset($state["tls"]["TLS $v"]));
        $names = fn(array $versions) => implode(" and ", array_map(fn($v) => "TLS $v", $versions));
        if (!empty($accepted)) {
            $addCheck(
                "SSL / TLS",
                "Minimum TLS Version",
                "fail",
                0,
                6,
                "Still accepts " . $names($accepted),
                "Turn off " . $names($accepted) . " so the server requires TLS " . MIN_TLS_VERSION . " or newer (e.g. ssl_protocols in Nginx, SSLProtocol in Apache, or the minimum TLS version setting at your CDN).",
            );
        } elseif (!empty($unknown)) {
            // Not established: don't penalise, but don't award points either.
            $addCheck(
                "SSL / TLS",
                "Minimum TLS Version",
                "warn",
                0,
                0,
                "Could not verify " . $names($unknown),
                "The server did not give a clear answer when offered an older TLS version. This is tried again on the next check.",
            );
        } else {
            $addCheck(
                "SSL / TLS",
                "Minimum TLS Version",
                "pass",
                6,
                6,
                "Requires TLS " . MIN_TLS_VERSION . " or newer",
            );
        }
    }
    // --- DNS INFRASTRUCTURE ---
    $nsCount = count($dns["NS"] ?? []);
    if ($nsCount >= 2) {
        $addCheck(
            "DNS Infrastructure",
            "Nameserver Redundancy",
            "pass",
            8,
            8,
            "$nsCount nameservers active",
        );
    } else {
        $addCheck(
            "DNS Infrastructure",
            "Nameserver Redundancy",
            "fail",
            0,
            8,
            "$nsCount nameserver",
            "Configure at least two geographically redundant nameservers.",
        );
    }
    if (!empty($dns["CAA"])) {
        $addCheck(
            "DNS Infrastructure",
            "CAA Records",
            "pass",
            6,
            6,
            count($dns["CAA"]) . " rule(s) defined",
        );
    } else {
        $addCheck(
            "DNS Infrastructure",
            "CAA Records",
            "warn",
            0,
            6,
            "Missing",
            "Add CAA DNS records to restrict which Certificate Authorities can issue SSL certificates for your domain.",
        );
    }
    if (!empty($dns["DNSSEC_DS"])) {
        $addCheck(
            "DNS Infrastructure",
            "DNSSEC Signing",
            "pass",
            6,
            6,
            "Signed (DS record present)",
        );
    } else {
        $addCheck(
            "DNS Infrastructure",
            "DNSSEC Signing",
            "warn",
            0,
            6,
            "Not detected",
            "Enable DNSSEC at your DNS provider and registrar to prevent DNS spoofing and cache poisoning.",
        );
    }
    // --- WEB & HTTP SECURITY ---
    $httpCode = $web["http_status"] ?? 0;
    $httpRedir = $web["http_redirect"] ?? "";
    if (
        in_array($httpCode, [301, 302, 307, 308], true) &&
        str_starts_with(strtolower($httpRedir), "https://")
    ) {
        $addCheck(
            "Web & Headers",
            "HTTP → HTTPS Redirect",
            "pass",
            5,
            5,
            "Redirects ($httpCode)",
        );
    } else {
        $addCheck(
            "Web & Headers",
            "HTTP → HTTPS Redirect",
            "warn",
            0,
            5,
            "Status $httpCode",
            "Configure port 80 to issue a 301 permanent redirect to HTTPS.",
        );
    }
    if (!empty($hdrs["content-security-policy"])) {
        $addCheck(
            "Web & Headers",
            "Content-Security-Policy (CSP)",
            "pass",
            4,
            4,
            "Present",
        );
    } else {
        $addCheck(
            "Web & Headers",
            "Content-Security-Policy (CSP)",
            "warn",
            0,
            4,
            "Missing",
            "Define a Content-Security-Policy header to mitigate Cross-Site Scripting (XSS) and unauthorized script injection.",
        );
    }
    if (
        !empty($hdrs["x-frame-options"]) ||
        str_contains($hdrs["content-security-policy"] ?? "", "frame-ancestors")
    ) {
        $addCheck(
            "Web & Headers",
            "Clickjacking Protection",
            "pass",
            3,
            3,
            $hdrs["x-frame-options"] ?? "CSP frame-ancestors",
        );
    } else {
        $addCheck(
            "Web & Headers",
            "Clickjacking Protection",
            "warn",
            0,
            3,
            "Missing",
            'Set "X-Frame-Options: SAMEORIGIN" or CSP "frame-ancestors" to stop your site from being embedded in malicious iframes.',
        );
    }
    if (!empty($hdrs["x-content-type-options"])) {
        $addCheck(
            "Web & Headers",
            "X-Content-Type-Options",
            "pass",
            2,
            2,
            $hdrs["x-content-type-options"],
        );
    } else {
        $addCheck(
            "Web & Headers",
            "X-Content-Type-Options",
            "warn",
            0,
            2,
            "Missing",
            'Set "X-Content-Type-Options: nosniff" to prevent browsers from MIME-sniffing responses.',
        );
    }
    if (
        !empty($hdrs["referrer-policy"]) &&
        !empty($hdrs["permissions-policy"])
    ) {
        $addCheck(
            "Web & Headers",
            "Referrer & Permissions Policy",
            "pass",
            2,
            2,
            "Both configured",
        );
    } else {
        $missing = [];
        if (empty($hdrs["referrer-policy"])) {
            $missing[] = "Referrer-Policy";
        }
        if (empty($hdrs["permissions-policy"])) {
            $missing[] = "Permissions-Policy";
        }
        $addCheck(
            "Web & Headers",
            "Referrer & Permissions Policy",
            "warn",
            0,
            2,
            "Missing: " . implode(", ", $missing),
            "Add Referrer-Policy and Permissions-Policy headers to control referrer leakage and browser API access.",
        );
    }
    // --- REPUTATION (DNS blocklists) ---
    // Only scored when a snapshot includes reputation data (older snapshots are skipped).
    if (isset($state["reputation"]["checks"])) {
        $repChecks = $state["reputation"]["checks"];
        $groupsSpec = [
            "Domain Blocklists" => [
                "filter" => fn($c) => !filter_var($c["target"], FILTER_VALIDATE_IP),
                "points" => 10,
                "fix" => "Your domain is listed on a domain blocklist, so links to it and mail from it are likely being filtered. Find the cause (compromised site, spammy sends) and request delisting with each list.",
            ],
            "Server IP Blocklists" => [
                "filter" => fn($c) => (bool) filter_var($c["target"], FILTER_VALIDATE_IP),
                "points" => 8,
                "fix" => "A web or mail server IP is blocklisted. Check for compromised accounts or open relays on that server, then request delisting.",
            ],
        ];
        foreach ($groupsSpec as $label => $spec) {
            $subset = array_values(array_filter($repChecks, $spec["filter"]));
            if (empty($subset)) {
                continue;
            }
            $listed = array_filter($subset, fn($c) => $c["result"] === "listed");
            $errored = array_filter($subset, fn($c) => $c["result"] === "error");
            $answered = count($subset) - count($errored);
            $erroredLists = implode(", ", array_unique(array_column($errored, "list")));

            if (!empty($listed)) {
                $names = array_map(fn($c) => "{$c['list']} ({$c['target']})", $listed);
                $addCheck("Reputation", $label, "fail", 0, $spec["points"], "Listed on " . implode(", ", $names), $spec["fix"]);
            } elseif ($answered === 0) {
                // Nothing answered: don't penalise, but don't award points either.
                $addCheck(
                    "Reputation",
                    $label,
                    "warn",
                    0,
                    0,
                    "Could not verify (no answer from $erroredLists)",
                    "The blocklists did not answer. Most refuse queries sent via public DNS resolvers (1.1.1.1, 8.8.8.8): point the container at a local resolver such as Unbound, or set SPAMHAUS_DQS_KEY to a free Spamhaus DQS key.",
                );
            } else {
                $value = "Not listed (" . $answered . " lookup" . ($answered === 1 ? "" : "s") . ")";
                if ($erroredLists !== "") {
                    $value .= "; unverified: $erroredLists";
                }
                $addCheck("Reputation", $label, "pass", $spec["points"], $spec["points"], $value);
            }
        }
    }

    $score = $max > 0 ? (int) round(($earned / $max) * 100) : 0;
    $grade = scoreToGrade($score);
    return [
        "score" => $score,
        "grade" => $grade,
        "earned" => $earned,
        "max" => $max,
        "checks" => $checks,
    ];
}
/**
 * True if a stored snapshot never managed to fetch this part, so it holds no real value.
 * Snapshots from before 'unverified' existed can only be judged by what is missing.
 */
function isPartUnknown(array $state, string $part): bool
{
    if (($state["unverified"][$part] ?? "") === "unknown") {
        return true;
    }
    return match ($part) {
        "registration" => empty($state["registration"]["expires_at"]),
        "ssl" => empty($state["ssl"]["valid_to"]),
        "tls.1.0", "tls.1.1", "tls.1.2" => !isset($state["tls"]["TLS " . substr($part, 4)]),
        default => !isset($state[strtok($part, ".")]),
    };
}

/** Copy one part of a snapshot (see SNAPSHOT_PARTS) from $from into $to. */
function copyPart(array $from, array $to, string $part): array
{
    foreach (SNAPSHOT_PARTS[$part][1] as [$section, $field]) {
        if ($field === null) {
            $to[$section] = $from[$section] ?? [];
        } elseif (array_key_exists($field, $from[$section] ?? [])) {
            $to[$section][$field] = $from[$section][$field];
        }
    }
    return $to;
}

/**
 * Replace the parts of a fresh snapshot that could not be fetched with their last known
 * values, so a failed lookup never looks like something was removed.
 * 'unverified' becomes part => 'stale' (last known value kept) or 'unknown' (never fetched).
 */
function fillGaps(array $current, array $latest, array $baseline): array
{
    // Older snapshots stored failed lookups as empty values, so only the approved baseline is trusted then
    $sources = isset($latest["unverified"]) ? [$latest, $baseline] : [$baseline];
    $lastKnown = function (string $part) use ($sources): ?array {
        foreach ($sources as $source) {
            if (!isPartUnknown($source, $part)) {
                return $source;
            }
        }
        return null;
    };

    // whois.is can be behind the registry, so it only replaces a date from the registry with a later one
    $registration = $current["registration"];
    $source = $lastKnown("registration");
    if (isset($registration["expires_via"]) && $source && !isset($source["registration"]["expires_via"])) {
        $known = $source["registration"]["expires_at"];
        if ($known > $registration["expires_at"]) {
            $current["unverified"][] = "registration";
        } elseif ($known === $registration["expires_at"]) {
            unset($current["registration"]["expires_via"]); // confirms what the registry said
        }
    }

    $marks = [];
    foreach ($current["unverified"] as $part) {
        $source = $lastKnown($part);
        $marks[$part] = $source ? "stale" : "unknown";
        if ($source) {
            $current = copyPart($source, $current, $part);
        }
    }

    // Keep the newest creation date and registrar we have, whether or not the expiry date was found
    foreach (["created_at", "registrar"] as $field) {
        $value = $registration[$field] ?? $latest["registration"][$field] ?? $baseline["registration"][$field] ?? null;
        if ($value !== null) {
            $current["registration"][$field] = $value;
        }
    }

    // The site itself is down: keep that visible, but hold on to the details we can't see right now
    if (isset($current["ssl"]["error"]) && ($source = $lastKnown("ssl"))) {
        $current["ssl"] = ["error" => $current["ssl"]["error"]] + $source["ssl"];
        $marks["ssl"] ??= "stale";
    }
    foreach (["web.http" => "http_status", "web.https" => "status_code"] as $part => $statusField) {
        if ($current["web"][$statusField] === 0 && ($source = $lastKnown($part))) {
            $before = $current["web"];
            $current = copyPart($source, $current, $part);
            $current["web"][$statusField] = 0;
            if ($current["web"] !== $before) {
                $marks[$part] ??= "stale";
            }
        }
    }

    // Countdowns keep running on carried-over dates
    foreach (["ssl" => "valid_to", "registration" => "expires_at"] as $section => $field) {
        if (isset($marks[$section]) && !empty($current[$section][$field])) {
            $current[$section]["days_left"] = (int) floor((strtotime($current[$section][$field]) - time()) / 86400);
        }
    }

    // A blocklist that didn't answer hasn't delisted anything
    if ($source = $lastKnown("reputation")) {
        $checks = [];
        foreach ($current["reputation"]["checks"] as $c) {
            $checks["{$c['list']}: {$c['target']}"] = $c;
        }
        $ipsComplete = $current["reputation"]["ips_complete"] && !isset($marks["dns.A"]) && !isset($marks["dns.MX"]);
        foreach ($source["reputation"]["listed_on"] ?? [] as $entry) {
            $result = $checks[$entry]["result"] ?? ($ipsComplete ? "clean" : "error");
            if ($result === "error") {
                [$list, $target] = explode(": ", $entry, 2);
                $checks[$entry] = ["list" => $list, "target" => $target, "result" => "listed", "codes" => []];
                $current["reputation"]["listed_on"][] = $entry;
            }
        }
        $current["reputation"]["checks"] = array_values($checks);
        sort($current["reputation"]["listed_on"]);
    }

    $current["unverified"] = $marks;
    return $current;
}

/** Give a baseline its first real value for any part it never managed to fetch. */
function completeBaseline(array $baseline, array $current): array
{
    foreach (array_keys(SNAPSHOT_PARTS) as $part) {
        if (isPartUnknown($baseline, $part) && !isPartUnknown($current, $part)) {
            $baseline = copyPart($current, $baseline, $part);
            unset($baseline["unverified"][$part]);
        }
    }
    // The registry's own expiry date replaces one that came from whois.is
    if (isset($baseline["registration"]["expires_via"]) && !isset($current["registration"]["expires_via"])
        && !isPartUnknown($current, "registration")) {
        $baseline = copyPart($current, $baseline, "registration");
    }
    return $baseline;
}

/** Labels of the parts showing last known values because the latest check couldn't fetch them. */
function staleParts(array $state): array
{
    $stale = array_keys(array_filter($state["unverified"] ?? [], fn($mark) => $mark === "stale"));
    return array_map(fn($part) => SNAPSHOT_PARTS[$part][0] ?? $part, $stale);
}

/** Describe what changed since the baseline, reporting an outage as one line instead of many "removed" ones. */
function compareToBaseline(array $baseline, array $current): array
{
    $diffs = [];
    $sslDown = isset($current["ssl"]["error"]) && !isset($baseline["ssl"]["error"]);
    $httpsDown = ($current["web"]["status_code"] ?? null) === 0 && ($baseline["web"]["status_code"] ?? 0) !== 0;
    if ($sslDown || $httpsDown) {
        $reason = $sslDown ? $current["ssl"]["error"] : ($current["web"]["https_error"] ?? "");
        $diffs[] = "[UNREACHABLE] https: " . ($reason ?: "no response");
    }
    if ($httpsDown) {
        $current["web"]["status_code"] = $baseline["web"]["status_code"];
    }
    if (($current["web"]["http_status"] ?? null) === 0 && ($baseline["web"]["http_status"] ?? 0) !== 0) {
        $diffs[] = "[UNREACHABLE] http: no response on port 80";
        $current["web"]["http_status"] = $baseline["web"]["http_status"];
    }
    // Dates from whois.is may be out of date, so only the registry's own dates can raise an alert
    $viaWhois = isset($baseline["registration"]["expires_via"]) || isset($current["registration"]["expires_via"]);
    foreach ([&$baseline, &$current] as &$state) {
        if ($viaWhois) {
            unset($state["registration"]);
        }
        $state["tls"] ??= []; // missing from baselines older than the TLS version check
        unset(
            $state["unverified"],
            $state["ssl"]["error"],
            $state["web"]["https_error"],
            $state["reputation"]["ips_complete"],
            // Shown on the report page only: missing from older baselines, and worded differently by each source
            $state["registration"]["created_at"],
            $state["registration"]["registrar"],
        );
    }
    unset($state);
    return array_merge($diffs, findDifferences($baseline, $current));
}

/** How long ago a domain was registered: ['days', 'text' like "2 years, 3 months"], or null if unknown. */
function domainAge(?string $createdAt): ?array
{
    $created = $createdAt ? date_create_immutable($createdAt) : false;
    $now = new DateTimeImmutable();
    if (!$created || $created > $now) {
        return null;
    }
    $age = $created->diff($now);
    $parts = [];
    foreach ($age->y || $age->m ? ["year" => $age->y, "month" => $age->m] : ["day" => $age->d] as $unit => $n) {
        if ($n > 0) {
            $parts[] = "$n $unit" . ($n === 1 ? "" : "s");
        }
    }
    return ["days" => $age->days, "text" => implode(", ", $parts) ?: "Less than a day"];
}

function findDifferences(array $old, array $new, string $path = ""): array
{
    // Ignore volatile fields like days_left in baseline diffing so daily countdowns don't trigger alerts
    unset(
        $old["ssl"]["days_left"],
        $new["ssl"]["days_left"],
        $old["registration"]["days_left"],
        $new["registration"]["days_left"],
        // Only alert on blocklist listings changing, not per-query detail or resolver hiccups
        $old["reputation"]["checks"],
        $new["reputation"]["checks"]
    );
    $diffs = [];
    foreach (
        array_unique(array_merge(array_keys($old), array_keys($new)))
        as $key
    ) {
        $curr = $path ? "$path -> $key" : (string) $key;
        if (!array_key_exists($key, $old)) {
            $diffs[] = "[ADDED] $curr: " . json_encode($new[$key]);
        } elseif (!array_key_exists($key, $new)) {
            $diffs[] = "[REMOVED] $curr: " . json_encode($old[$key]);
        } elseif (is_array($old[$key]) && is_array($new[$key])) {
            $diffs = array_merge(
                $diffs,
                findDifferences($old[$key], $new[$key], $curr),
            );
        } elseif ($old[$key] !== $new[$key]) {
            $diffs[] =
                "[CHANGED] $curr:\n  Old: " .
                json_encode($old[$key]) .
                "\n  New: " .
                json_encode($new[$key]);
        }
    }
    return $diffs;
}
function sendMailgunAlert(string $domain, string $report): void
{
    $apiKey = getenv("MAILGUN_API_KEY");
    $mgDomain = getenv("MAILGUN_DOMAIN");
    $to = getenv("ALERT_TO_EMAIL");
    if (!$apiKey || !$mgDomain || !$to) {
        return;
    }
    $baseUrl = getenv("MAILGUN_REGION") === "eu"
        ? "https://api.eu.mailgun.net/"
        : "https://api.mailgun.net/";
    $ch = curl_init("$baseUrl/$mgDomain/messages");
    curl_setopt_array($ch, [
        CURLOPT_USERPWD => "api:$apiKey",
        CURLOPT_POST => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POSTFIELDS => [
            "from" => "Domain Watchdog <watchdog@$mgDomain>",
            "to" => $to,
            "subject" => "[ALERT] Configuration change detected on $domain",
            "text" => "Changes detected for $domain:\n\n$report\n\nLog in to your dashboard to acknowledge and update the baseline.",
        ],
    ]);
    curl_exec($ch);
}
function runCheckForDomain(PDO $db, int $domainId): void
{
    // Give each domain its own time allowance on the web. The command line worker has no limit to begin with.
    if ((int) ini_get("max_execution_time") > 0) {
        set_time_limit(120);
    }
    $stmt = $db->prepare("SELECT * FROM domains WHERE id = ?");
    $stmt->execute([$domainId]);
    $row = $stmt->fetch();
    $stmt->closeCursor(); // an open read would lock the database against other writes for the whole check
    if (!$row) {
        return;
    }
    $current = gatherState($db, $row["domain"], $row["dkim_selector"], $domainId);
    $baseline = json_decode($row["baseline_json"] ?? "", true) ?: [];
    $latest = json_decode($row["latest_json"] ?? "", true) ?: [];
    $current = fillGaps($current, $latest, $baseline);
    $currentJson = json_encode($current, JSON_PRETTY_PRINT);
    if (empty($row["baseline_json"])) {
        $upd = $db->prepare(
            "UPDATE domains SET baseline_json = ?, latest_json = ?, status = 'ok', last_checked = CURRENT_TIMESTAMP WHERE id = ?",
        );
        $upd->execute([$currentJson, $currentJson, $domainId]);
        return;
    }
    // Fill in anything the baseline never captured without alerting: lookups that failed when it
    // was taken, and reputation for baselines from before those checks existed.
    $completed = completeBaseline($baseline, $current);
    if (!isset($completed["reputation"])) {
        $completed["reputation"] = $current["reputation"];
    }
    if ($completed !== $baseline) {
        $baseline = $completed;
        $db->prepare("UPDATE domains SET baseline_json = ? WHERE id = ?")
            ->execute([json_encode($baseline, JSON_PRETTY_PRINT), $domainId]);
    }
    $diffs = compareToBaseline($baseline, $current);
    if (!empty($diffs)) {
        $report = implode("\n\n", $diffs);
        $db->prepare(
            "UPDATE domains SET latest_json = ?, status = 'changed', last_checked = CURRENT_TIMESTAMP WHERE id = ?",
        )->execute([$currentJson, $domainId]);
        $lastAlert = $db->prepare(
            "SELECT diff_summary FROM alerts WHERE domain_id = ? AND acknowledged = 0 ORDER BY id DESC LIMIT 1",
        );
        $lastAlert->execute([$domainId]);
        if ($lastAlert->fetchColumn() !== $report) {
            $db->prepare(
                "INSERT INTO alerts (domain_id, diff_summary) VALUES (?, ?)",
            )->execute([$domainId, $report]);
            sendMailgunAlert($row["domain"], $report);
        }
    } else {
        $db->prepare(
            "UPDATE domains SET latest_json = ?, status = 'ok', last_checked = CURRENT_TIMESTAMP WHERE id = ?",
        )->execute([$currentJson, $domainId]);
    }
}
