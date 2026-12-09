<?php
declare(strict_types=1);
require_once __DIR__ . '/kit.php';


const SC_UA = 'Sitecheck/1.0 (+passive security check)';
const SC_MAX_BODY = 65536;
const SC_EXPOSED = [
    ['/.env', 'a .env file with secrets', '/^[A-Z][A-Z0-9_]{2,}\s*=/m'],
    ['/.git/HEAD', 'a public .git folder', '/^ref: refs\//'],
    ['/.git/config', 'a public .git folder', '/\[core\]/'],
    ['/phpinfo.php', 'a phpinfo() page', '/phpinfo\(\)|PHP Version/'],
    ['/info.php', 'a phpinfo() page', '/phpinfo\(\)|PHP Version/'],
    ['/wp-config.php.bak', 'a copy of wp-config.php', '/DB_PASSWORD|DB_NAME/'],
    ['/wp-config.php~', 'a copy of wp-config.php', '/DB_PASSWORD|DB_NAME/'],
    ['/wp-config.php.old', 'a copy of wp-config.php', '/DB_PASSWORD|DB_NAME/'],
    ['/.DS_Store', 'a .DS_Store file listing your folders', "/^\x00\x00\x00\x01Bud1/"],
    ['/backup.zip', 'a backup archive', "/^PK\x03\x04/"],
    ['/backup.sql', 'a database dump', '/CREATE TABLE|INSERT INTO/i'],
    ['/db.sql', 'a database dump', '/CREATE TABLE|INSERT INTO/i'],
    ['/dump.sql', 'a database dump', '/CREATE TABLE|INSERT INTO/i'],
    ['/.htpasswd', 'a password file', '/^[^:\s]+:(\$|\{SHA\}|[A-Za-z0-9.\/]{13})/m'],
    ['/id_rsa', 'a private SSH key', '/BEGIN (RSA|OPENSSH|EC) PRIVATE KEY/'],
    ['/server-status', 'the Apache status page', '/Apache Server Status/'],
];

function sc_allow_private(): bool { return getenv('SITECHECK_ALLOW_PRIVATE') === '1'; }

function sc_parse_target(string $input): array|string {
    $input = trim($input);
    if ($input === '' || strlen($input) > 253) return 'Enter a website address, like example.com.';
    $typedScheme = preg_match('#^http://#i', $input) ? 'http' : 'https';
    if (!preg_match('#^[a-z][a-z0-9+.-]*://#i', $input)) $input = 'https://' . $input;
    $p = parse_url($input);
    if ($p === false || empty($p['host'])) return 'That does not look like a website address.';
    if (!in_array(strtolower($p['scheme'] ?? ''), ['http', 'https'], true)) return 'Only http and https addresses can be checked.';
    if (isset($p['user']) || isset($p['pass'])) return 'Remove the username and password from the address.';
    $host = strtolower(rtrim($p['host'], '.'));
    $port = $p['port'] ?? null;
    if ($port !== null && !sc_allow_private() && !in_array($port, [80, 443], true)) return 'Only the standard web ports (80 and 443) can be checked.';
    if (str_starts_with($host, '[')) $host = trim($host, '[]');
    $isIp = filter_var($host, FILTER_VALIDATE_IP) !== false;
    if (!$isIp) {
        if (function_exists('idn_to_ascii')) {
            $ascii = idn_to_ascii($host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
            if ($ascii === false) return 'That does not look like a website address.';
            $host = $ascii;
        }
        if (!preg_match('/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/', $host)) return 'That does not look like a website address.';
        if (!str_contains($host, '.') && !sc_allow_private()) return 'Enter a full address, like example.com.';
    }
    return [$host, $port, $typedScheme];
}

function sc_public_ip(string $ip): bool { return kit_public_ip($ip); }

function sc_resolve(string $host): array|string {
    if (filter_var($host, FILTER_VALIDATE_IP)) $ips = [$host];
    else {
        $ips = [];
        foreach (@dns_get_record($host, DNS_A | DNS_AAAA) ?: [] as $r) $ips[] = $r['ip'] ?? $r['ipv6'] ?? null;
        $ips = array_values(array_filter(array_unique($ips)));
    }
    if (!$ips) return 'We could not find that website. Check the spelling.';
    if (!sc_allow_private()) foreach ($ips as $ip) {
        if (!sc_public_ip($ip)) return 'That address points to a private network, so it cannot be checked.';
    }
    return $ips;
}

function sc_request(string $scheme, string $host, ?int $port, string $path, bool $verify = true): array {
    $ips = sc_resolve($host);
    $out = ['status' => 0, 'headers' => [], 'body' => '', 'error' => null, 'tls_ok' => null, 'cert_expires' => null];
    if (is_string($ips)) { $out['error'] = $ips; return $out; }
    $port ??= $scheme === 'https' ? 443 : 80;
    $ip = $ips[0];
    $url = sprintf('%s://%s%s%s', $scheme, str_contains($host, ':') ? "[$host]" : $host, ($port === 80 && $scheme === 'http') || ($port === 443 && $scheme === 'https') ? '' : ":$port", $path);
    $c = curl_init($url);
    curl_setopt_array($c, [
        CURLOPT_RESOLVE => ["$host:$port:" . (str_contains($ip, ':') ? "[$ip]" : $ip)],
        CURLOPT_FOLLOWLOCATION => false, CURLOPT_TIMEOUT => 8, CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_USERAGENT => SC_UA, CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        CURLOPT_SSL_VERIFYPEER => $verify, CURLOPT_SSL_VERIFYHOST => $verify ? 2 : 0, CURLOPT_CERTINFO => true,
        CURLOPT_HTTPHEADER => ['Accept: text/html,*/*;q=0.5', 'Accept-Encoding: identity'],
        CURLOPT_HEADERFUNCTION => function ($c, $line) use (&$out) {
            $t = trim($line);
            if (str_starts_with($t, 'HTTP/')) $out['headers'] = [];
            elseif (($i = strpos($t, ':')) > 0) $out['headers'][strtolower(substr($t, 0, $i))][] = trim(substr($t, $i + 1));
            return strlen($line);
        },
        CURLOPT_WRITEFUNCTION => function ($c, $data) use (&$out) {
            $out['body'] .= $data;
            return strlen($out['body']) > SC_MAX_BODY ? -1 : strlen($data);
        },
    ]);
    curl_exec($c);
    $errno = curl_errno($c);
    $out['status'] = (int) curl_getinfo($c, CURLINFO_RESPONSE_CODE);
    if ($scheme === 'https') {
        $out['tls_ok'] = $errno === 0 || $errno === 23  ? true : (in_array($errno, [51, 58, 59, 60, 77, 83], true) ? false : null);
        foreach (curl_getinfo($c, CURLINFO_CERTINFO)[0] ?? [] as $k => $v) {
            if (stripos($k, 'expire') !== false && ($t = strtotime($v))) $out['cert_expires'] = $t;
        }
    }
    if ($errno && $errno !== 23) $out['error'] = $errno === 28 ? 'The site took too long to answer.' : 'Could not connect (' . curl_error($c) . ').';
    curl_close($c);
    return $out;
}

function sc_front(string $scheme, string $host, ?int $port): array {
    $path = '/';
    for ($hop = 0; $hop < 4; $hop++) {
        $r = sc_request($scheme, $host, $port, $path);
        if ($r['tls_ok'] === false) {
            $tls = $r;
            $r = sc_request($scheme, $host, $port, $path, false);
            $r['tls_ok'] = false;
            $r['cert_expires'] = $r['cert_expires'] ?? $tls['cert_expires'];
        }
        $loc = $r['headers']['location'][0] ?? null;
        if (!$loc || $r['status'] < 300 || $r['status'] > 399 || $hop === 3) { $r['scheme'] = $scheme; $r['host'] = $host; $r['port'] = $port; return $r; }
        $next = parse_url($loc);
        if ($next === false) { $r['scheme'] = $scheme; $r['host'] = $host; $r['port'] = $port; return $r; }
        $nscheme = strtolower($next['scheme'] ?? $scheme);
        $nhost = strtolower($next['host'] ?? $host);
        $nport = isset($next['port']) ? (int) $next['port'] : (isset($next['host']) ? null : $port);
        if (!in_array($nscheme, ['http', 'https'], true) || ($nport !== null && !sc_allow_private() && !in_array($nport, [80, 443], true))) { $r['scheme'] = $scheme; $r['host'] = $host; $r['port'] = $port; return $r; }
        [$scheme, $host, $port] = [$nscheme, $nhost, $nport];
        $path = ($next['path'] ?? '/') . (isset($next['query']) ? '?' . $next['query'] : '');
        if ($path === '' || $path[0] !== '/') $path = '/';
    }
    return $r;
}

function sc_f(string $id, string $level, string $title, string $detail, string $fix = '', int $weight = 0): array {
    return compact('id', 'level', 'title', 'detail', 'fix', 'weight');
}

function sc_csp_directive(string $csp, string $name): ?string {
    foreach (explode(';', $csp) as $d) {
        $d = trim($d);
        if ($d !== '' && strcasecmp(strtok($d, " \t"), $name) === 0) return trim(substr($d, strlen($name)));
    }
    return null;
}

function sc_check_https(array $http, array $front, string $host): array {
    $f = [];
    $httpsOk = $front['scheme'] === 'https' && $front['status'] > 0;
    $f[] = $httpsOk ? sc_f('https', 'pass', 'The site uses HTTPS', 'Visitors get an encrypted connection.', '', 15)
        : sc_f('https', 'fail', 'The site does not use HTTPS', 'Anything visitors type, including passwords, can be read by others on the same network.', "Get a free certificate (Let's Encrypt, or the HTTPS switch in your host's panel) and serve the site over HTTPS.", 46);
    if ($httpsOk) {
        $f[] = $front['tls_ok'] === false
            ? sc_f('cert', 'fail', 'The security certificate is not trusted', 'Browsers show a scary warning to visitors. The certificate may be expired, for another name, or self-made.', 'Install a valid certificate for this exact name and renew it before it runs out.', 10)
            : sc_f('cert', 'pass', 'The security certificate is valid', 'Browsers trust it.', '', 10);
        if ($front['tls_ok'] !== false && $front['cert_expires']) {
            $days = (int) floor(($front['cert_expires'] - time()) / 86400);
            $f[] = $days < 14
                ? sc_f('cert-expiry', 'warn', "The certificate runs out in $days days", 'If it is not renewed, visitors will get a warning.', 'Turn on automatic renewal with your host or certbot.', 3)
                : sc_f('cert-expiry', 'pass', "The certificate is good for $days more days", '', '', 3);
        }
        $loc = $http['headers']['location'][0] ?? '';
        if ($http['status'] === 0) $f[] = sc_f('http-redirect', 'pass', 'Plain http is not offered', 'The site does not answer on the unencrypted port at all.', '', 8);
        elseif ($http['status'] >= 300 && $http['status'] < 400 && stripos($loc, 'https://') === 0) $f[] = sc_f('http-redirect', 'pass', 'http sends visitors to https', '', '', 8);
        else $f[] = sc_f('http-redirect', 'fail', 'http does not send visitors to https', 'Someone who types the address without https stays on the unencrypted site.', "Redirect all http requests to https with a 301.\nnginx:  return 301 https://\$host\$request_uri;\nApache: Redirect permanent / https://$host/", 8);
    }
    return $f;
}

function sc_check_headers(array $h, bool $https): array {
    $f = [];
    $get = fn(string $n) => $h[$n][0] ?? null;

    $hsts = $get('strict-transport-security');
    if (!$https) {  }
    elseif ($hsts === null) $f[] = sc_f('hsts', 'fail', 'No HSTS header', 'Browsers are not told to always use https for your site, which leaves a gap for downgrade attacks.', "Send: Strict-Transport-Security: max-age=31536000; includeSubDomains\n(Start with a short max-age while testing.)", 10);
    else {
        preg_match('/max-age\s*=\s*"?(\d+)/i', $hsts, $m);
        $age = (int) ($m[1] ?? 0);
        $f[] = $age >= 15552000 ? sc_f('hsts', 'pass', 'HSTS is on', "Browsers remember to use https for " . round($age / 86400) . " days.", '', 10)
            : sc_f('hsts', 'warn', 'HSTS is on but short', 'The remembered time is under 6 months.', 'Raise max-age to 31536000 (one year) once everything works over https.', 10);
    }

    $csp = $get('content-security-policy');
    if ($csp === null) $f[] = sc_f('csp', 'fail', 'No Content-Security-Policy', 'Nothing limits which scripts can run on your pages, so a single injected script can steal data.', "Start with: Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'\nThen allow only the extra sources you really use.", 15);
    else {
        $script = sc_csp_directive($csp, 'script-src') ?? sc_csp_directive($csp, 'default-src') ?? '';
        $bad = [];
        if (preg_match("/'unsafe-inline'/i", $script) && !preg_match("/'(nonce-|sha\d+-)|'strict-dynamic'/i", $script)) $bad[] = "'unsafe-inline'";
        if (preg_match("/'unsafe-eval'/i", $script)) $bad[] = "'unsafe-eval'";
        if (preg_match('/(^|\s)(\*|https?:|data:)(\s|$)/i', $script)) $bad[] = 'a wildcard source';
        if ($script === '') $bad[] = 'no script-src or default-src';
        $f[] = $bad ? sc_f('csp', 'warn', 'The Content-Security-Policy is weak', 'It allows ' . implode(' and ', $bad) . ', which lets injected scripts run.', "Remove those sources. Use nonces or hashes instead of 'unsafe-inline', and name the exact hosts you trust.", 15)
            : sc_f('csp', 'pass', 'A strong Content-Security-Policy is set', 'Scripts are limited to sources you chose.', '', 15);
    }

    $f[] = strtolower($get('x-content-type-options') ?? '') === 'nosniff'
        ? sc_f('nosniff', 'pass', 'Browsers must trust the declared file types', '', '', 5)
        : sc_f('nosniff', 'fail', 'No X-Content-Type-Options', 'Browsers may guess a file is a script even if you say it is not.', 'Send: X-Content-Type-Options: nosniff', 5);

    $xfo = strtoupper($get('x-frame-options') ?? '');
    $fa = $csp !== null ? sc_csp_directive($csp, 'frame-ancestors') : null;
    $f[] = ($fa !== null && $fa !== '*') || in_array($xfo, ['DENY', 'SAMEORIGIN'], true)
        ? sc_f('framing', 'pass', 'Other sites cannot put yours in a frame', 'This blocks clickjacking.', '', 6)
        : sc_f('framing', 'fail', 'Other sites can put yours in a frame', 'An attacker can hide your page under a fake one and trick visitors into clicking.', "Send: Content-Security-Policy: frame-ancestors 'none'  (or X-Frame-Options: DENY)", 6);

    $f[] = $get('referrer-policy') !== null && !in_array(strtolower($get('referrer-policy')), ['unsafe-url', 'no-referrer-when-downgrade'], true)
        ? sc_f('referrer', 'pass', 'A Referrer-Policy is set', 'Less of your page address leaks to other sites.', '', 4)
        : sc_f('referrer', 'warn', 'No safe Referrer-Policy', 'Full page addresses, which can hold private tokens, may be shared with other sites.', 'Send: Referrer-Policy: strict-origin-when-cross-origin', 4);

    $f[] = $get('permissions-policy') !== null
        ? sc_f('permissions', 'pass', 'A Permissions-Policy is set', 'Camera, microphone and location are limited.', '', 3)
        : sc_f('permissions', 'warn', 'No Permissions-Policy', 'Embedded content could ask for the camera, microphone or location.', 'Send: Permissions-Policy: camera=(), microphone=(), geolocation=()', 3);
    return $f;
}

function sc_check_cookies(array $h): array {
    $cookies = $h['set-cookie'] ?? [];
    if (!$cookies) return [sc_f('cookies', 'pass', 'No cookies are set on the front page', '', '', 8)];
    $issues = [];
    foreach ($cookies as $c) {
        $name = trim(strtok($c, '='));
        $missing = [];
        if (!preg_match('/;\s*secure\b/i', $c)) $missing[] = 'Secure';
        if (!preg_match('/;\s*httponly\b/i', $c)) $missing[] = 'HttpOnly';
        if (!preg_match('/;\s*samesite\s*=\s*(lax|strict|none)/i', $c)) $missing[] = 'SameSite';
        if ($missing) $issues[] = "$name is missing " . implode(', ', $missing);
    }
    return [$issues
        ? sc_f('cookies', 'warn', 'Some cookies are not locked down', implode('. ', $issues) . '.', 'Add Secure; HttpOnly; SameSite=Lax to cookies. In PHP: session.cookie_secure=1, session.cookie_httponly=1, session.cookie_samesite=Lax.', 8)
        : sc_f('cookies', 'pass', 'Cookies are locked down', count($cookies) . ' cookie(s) use Secure, HttpOnly and SameSite.', '', 8)];
}

function sc_check_leaks(array $h): array {
    $leaks = [];
    if (($s = $h['server'][0] ?? '') !== '' && preg_match('/\d+\.\d+/', $s)) $leaks[] = "Server: $s";
    if (isset($h['x-powered-by'])) $leaks[] = 'X-Powered-By: ' . $h['x-powered-by'][0];
    return [$leaks
        ? sc_f('leaks', 'warn', 'The server tells everyone its software version', implode(', ', $leaks) . '. Attackers use this to look for known bugs.', "Hide it. PHP: expose_php=Off. nginx: server_tokens off;. Apache: ServerTokens Prod and ServerSignature Off.", 4)
        : sc_f('leaks', 'pass', 'The server does not announce its version', '', '', 4)];
}

function sc_check_exposed(string $scheme, string $host, ?int $port, ?int $deadline = null): array {
    $found = [];
    foreach (SC_EXPOSED as [$path, $what, $re]) {
        if ($deadline !== null && time() > $deadline) break;
        $r = sc_request($scheme, $host, $port, $path, false);
        if ($r['status'] === 200 && preg_match($re, substr($r['body'], 0, 4096))) $found[$path] = $what;
    }
    return [$found
        ? sc_f('exposed', 'fail', 'Private files are public', implode('; ', array_map(fn($p, $w) => "$p is $w", array_keys($found), $found)) . '. Anyone can download them.', 'Remove these files from the web folder now, then change any passwords or keys that were inside them. Block dotfiles in your server config.', 15)
        : sc_f('exposed', 'pass', 'No private files found at common spots', 'We looked for ' . count(SC_EXPOSED) . ' well-known files such as .env and .git.', '', 15)];
}

function sc_check_securitytxt(string $scheme, string $host, ?int $port): array {
    $r = sc_request($scheme, $host, $port, '/.well-known/security.txt', false);
    return [$r['status'] === 200 && preg_match('/^Contact:/mi', $r['body'])
        ? sc_f('securitytxt', 'pass', 'A security.txt tells people how to report problems', '', '', 3)
        : sc_f('securitytxt', 'warn', 'No security.txt', 'Researchers who find a problem have no clear way to tell you.', 'Add /.well-known/security.txt with a line like: Contact: mailto:security@yourdomain.com and an Expires date.', 3)];
}

// ---- minimum TLS version ----

/** Tries to connect using only TLS 1.0 or 1.1. Returns true (accepted), false (refused by the server) or null (could not tell). */
function sc_tls_old_accepted(string $host, ?int $port): ?bool {
    if (isset($GLOBALS['sc_tls_probe'])) return ($GLOBALS['sc_tls_probe'])($host, $port);
    if (!defined('CURL_SSLVERSION_MAX_TLSv1_1') || !defined('CURL_SSLVERSION_TLSv1_0')) return null;
    $ips = sc_resolve($host);
    if (is_string($ips)) return null;
    $port ??= 443;
    $ip = $ips[0];
    $c = curl_init("https://$host:$port/");
    curl_setopt_array($c, [
        CURLOPT_RESOLVE => ["$host:$port:" . (str_contains($ip, ':') ? "[$ip]" : $ip)],
        CURLOPT_NOBODY => true, CURLOPT_FOLLOWLOCATION => false, CURLOPT_TIMEOUT => 8, CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_USERAGENT => SC_UA, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0,
        CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_0 | CURL_SSLVERSION_MAX_TLSv1_1, CURLOPT_SSL_CIPHER_LIST => 'ALL:@SECLEVEL=0', // lets this one test speak old TLS
    ]);
    @curl_exec($c);
    $errno = curl_errno($c);
    $msg = strtolower(curl_error($c));
    $handshook = curl_getinfo($c, CURLINFO_APPCONNECT_TIME) > 0; // the TLS handshake finished, whatever happened after
    curl_close($c);
    if ($errno === 0 || $handshook) return true;
    // The server said no (protocol version alert) or closed the connection during the handshake.
    if (preg_match('/protocol version|alert|handshake failure|wrong version|unsupported protocol|connection reset|unexpected eof|eof/', $msg) && !str_contains($msg, 'no protocols available') && !str_contains($msg, 'no cipher') ) return false;
    return null; // our own computer refused to speak such an old version, or the connection failed: we cannot tell
}

function sc_check_tls(string $host, ?int $port): array {
    $r = sc_tls_old_accepted($host, $port);
    if ($r === true) return [sc_f('tls-version', 'warn', 'Old TLS versions are still switched on', 'The server still accepts TLS 1.0 or 1.1. Browsers stopped using them years ago, and they have known weaknesses.', "Allow only TLS 1.2 and 1.3.\nnginx:   ssl_protocols TLSv1.2 TLSv1.3;\nApache:  SSLProtocol -all +TLSv1.2 +TLSv1.3\nOn shared hosting, look for a minimum TLS version setting, or ask your host.", 5)];
    if ($r === false) return [sc_f('tls-version', 'pass', 'Only modern TLS versions are accepted', 'TLS 1.0 and 1.1 are refused.', '', 5)];
    return [sc_f('tls-version', 'warn', 'Could not test the minimum TLS version', 'This computer could not try old TLS versions, so the result is unknown. This part is not counted in the grade.', '', 0)];
}

// ---- email and DNS records (shown separately; they do not change the grade) ----

/** The domain a site's email and certificate records usually live on (the site name without "www." and similar). */
function sc_base_domain(string $host): string {
    $labels = explode('.', $host);
    $second = ['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'or', 'ne', 'go'];
    $keep = count($labels) >= 3 && strlen(end($labels)) === 2 && in_array($labels[count($labels) - 2], $second, true) ? 3 : 2;
    return implode('.', array_slice($labels, -$keep));
}

function sc_dns(string $type, string $name): array {
    if (isset($GLOBALS['sc_dns'])) return ($GLOBALS['sc_dns'])($type, $name);
    $const = ['TXT' => DNS_TXT, 'CAA' => defined('DNS_CAA') ? DNS_CAA : null][$type] ?? null;
    if ($const === null) return [];
    return @dns_get_record($name, $const) ?: [];
}

function sc_check_dns(string $host): array {
    if (filter_var($host, FILTER_VALIDATE_IP) || !str_contains($host, '.')) return [];
    $d = sc_base_domain($host);
    $out = [];
    $txt = fn(string $n) => array_map(fn($r) => (string) ($r['txt'] ?? implode('', $r['entries'] ?? [])), sc_dns('TXT', $n));

    $spf = array_values(array_filter($txt($d), fn($t) => preg_match('/^v=spf1(\s|$)/i', $t)));
    if (count($spf) > 1) $out[] = sc_f('spf', 'warn', 'More than one SPF record', "$d has " . count($spf) . ' SPF records. Receivers may ignore all of them.', 'Combine them into one TXT record that starts with v=spf1.');
    elseif (!$spf) $out[] = sc_f('spf', 'warn', 'No SPF record', "Without SPF, anyone can pretend to send email from $d, and real mail is more likely to land in spam. Ignore this if the domain never sends email.", "Add a TXT record on $d, for example:  v=spf1 include:_spf.your-mail-provider.com ~all");
    else $out[] = sc_f('spf', preg_match('/\s\+?all\s*$/i', $spf[0]) ? 'warn' : 'pass', preg_match('/\s\+?all\s*$/i', $spf[0]) ? 'SPF allows anyone to send' : 'SPF record found', preg_match('/\s\+?all\s*$/i', $spf[0]) ? 'It ends with "all" or "+all", which lets any server send as you.' : 'Receivers can tell which servers may send email for this domain.', 'End the record with ~all or -all.');

    $dm = array_values(array_filter($txt('_dmarc.' . $d), fn($t) => preg_match('/^v=DMARC1\b/i', $t)));
    if (!$dm) $out[] = sc_f('dmarc', 'warn', 'No DMARC record', "DMARC tells receivers what to do with mail that fakes $d. Ignore this if the domain never sends email.", "Add a TXT record on _dmarc.$d, to start watching:  v=DMARC1; p=none; rua=mailto:you@$d\nThen move to p=quarantine once real mail passes.");
    elseif (preg_match('/\bp\s*=\s*none\b/i', $dm[0])) $out[] = sc_f('dmarc', 'warn', 'DMARC only watches, it does not protect', 'The policy is p=none: fake mail is reported but still delivered.', 'Once reports look clean, change p=none to p=quarantine, then p=reject.');
    else $out[] = sc_f('dmarc', 'pass', 'DMARC is set up', 'Receivers are told to quarantine or reject mail that fakes this domain.');

    $caa = [];
    foreach ([$host, $d] as $n) { $caa = sc_dns('CAA', $n); if ($caa) break; }
    $out[] = $caa ? sc_f('caa', 'pass', 'A CAA record limits who may issue certificates', 'Only the certificate companies you named can issue one for this domain.')
        : sc_f('caa', 'warn', 'No CAA record', 'Any certificate company may issue a certificate for this domain. A CAA record narrows that.', "Add a CAA record on $d, for example:  0 issue \"letsencrypt.org\"");
    return $out;
}

function sc_grade(array $findings): array {
    $total = $got = 0;
    foreach ($findings as $f) {
        $total += $f['weight'];
        $got += ['pass' => 1, 'warn' => 0.5, 'fail' => 0][$f['level']] * $f['weight'];
    }
    $pct = $total ? (int) round($got / $total * 100) : 0;
    $letter = $pct >= 90 ? 'A' : ($pct >= 80 ? 'B' : ($pct >= 65 ? 'C' : ($pct >= 50 ? 'D' : 'F')));
    return ['score' => $pct, 'grade' => $letter];
}

function sc_scan(string $input): array {
    $t = sc_parse_target($input);
    if (is_string($t)) return ['error' => $t];
    [$host, $port, $scheme] = $t;
    $ips = sc_resolve($host);
    if (is_string($ips)) return ['error' => $ips];
    $deadline = time() + 40;
    $http = sc_request('http', $host, $scheme === 'http' ? $port : null, '/', false);
    $front = sc_front($scheme, $host, $port);
    if ($front['status'] === 0 && $front['error'] && $port === null && $scheme === 'https') {
        $try = sc_front('http', $host, null);
        if ($try['status'] > 0) $front = $try;
    }
    if ($front['status'] === 0) return ['error' => $front['error'] ?? 'The site did not answer.'];
    $https = $front['scheme'] === 'https';
    $fin = [$front['scheme'], $front['host'], $front['port']];
    $findings = array_merge(
        sc_check_https($http, $front, $host),
        $https ? sc_check_tls($front['host'], $front['port']) : [],
        sc_check_headers($front['headers'], $https),
        sc_check_cookies($front['headers']),
        sc_check_leaks($front['headers']),
        sc_check_exposed(...[...$fin, $deadline]),
        sc_check_securitytxt(...$fin)
    );
    return ['host' => $front['host'], 'url' => sprintf('%s://%s/', $front['scheme'], $front['host']), 'findings' => $findings, 'dns' => sc_check_dns($host)] + sc_grade($findings);
}


function sc_data_dir(): string {
    $dir = getenv('SITECHECK_DATA_DIR') ?: dirname(__DIR__) . '/sitecheck_data';
    $real = realpath($dir) ?: $dir;
    if (str_starts_with($real . '/', rtrim(realpath(__DIR__) ?: __DIR__, '/') . '/')) throw new RuntimeException('SITECHECK_DATA_DIR must be outside the web folder.');
    if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) throw new RuntimeException('Cannot create the data folder.');
    return $dir;
}

function sc_db(): PDO {
    static $db;
    if ($db) return $db;
    $dir = sc_data_dir();
    $db = new PDO('sqlite:' . $dir . '/sitecheck.db');
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $db->exec('CREATE TABLE IF NOT EXISTS hits (who TEXT NOT NULL, at INTEGER NOT NULL)');
    $db->exec('CREATE INDEX IF NOT EXISTS hits_at ON hits (at)');
    if (!file_exists($dir . '/secret')) file_put_contents($dir . '/secret', bin2hex(random_bytes(32)));
    @chmod($dir . '/secret', 0600);
    return $db;
}

function sc_allow(string $ip): bool {
    $db = sc_db();
    $db->exec('DELETE FROM hits WHERE at < ' . (time() - 3600));
    $secret = trim((string) file_get_contents(sc_data_dir() . '/secret'));
    $who = hash_hmac('sha256', kit_net($ip), $secret);
    $perIp = (int) (getenv('SITECHECK_PER_IP_HOUR') ?: 10);
    $global = (int) (getenv('SITECHECK_GLOBAL_HOUR') ?: 300);
    $q = $db->prepare('SELECT COUNT(*) FROM hits WHERE who = ?');
    $q->execute([$who]);
    if ((int) $q->fetchColumn() >= $perIp) return false;
    if ((int) $db->query('SELECT COUNT(*) FROM hits')->fetchColumn() >= $global) return false;
    $db->prepare('INSERT INTO hits (who, at) VALUES (?, ?)')->execute([$who, time()]);
    return true;
}
