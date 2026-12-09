<?php
// Run with: php tests/run.php   (needs curl, intl, pdo_sqlite)
declare(strict_types=1);
$root = dirname(__DIR__);
$work = sys_get_temp_dir() . '/sitecheck-test-' . bin2hex(random_bytes(4));
mkdir($work, 0700, true);
putenv('SITECHECK_ALLOW_PRIVATE=1');
putenv("SITECHECK_DATA_DIR=$work/data");
$passed = $failed = 0;
function check(string $name, bool $ok, string $info = ''): void {
    global $passed, $failed;
    $ok ? $passed++ : $failed++;
    echo ($ok ? 'PASS ' : 'FAIL ') . $name . ($ok || $info === '' ? '' : "  ($info)") . "\n";
}
require "$root/lib.php";
function level(array $r, string $id): string { foreach ($r['findings'] as $f) if ($f['id'] === $id) return $f['level']; return 'missing'; }

check('parse: a bare name gets https', sc_parse_target('Example.COM') === ['example.com', null, 'https']);
check('parse: a path is ignored, http is kept', sc_parse_target('http://example.com/a/b?x=1') === ['example.com', null, 'http']);
putenv('SITECHECK_ALLOW_PRIVATE=0');
check('parse: credentials are refused', is_string(sc_parse_target('https://user:pw@example.com')));
check('parse: other schemes are refused', is_string(sc_parse_target('ftp://example.com')) && is_string(sc_parse_target('file:///etc/passwd')));
check('parse: odd ports are refused', is_string(sc_parse_target('example.com:22')) && is_string(sc_parse_target('example.com:8080')));
check('parse: junk is refused', is_string(sc_parse_target('')) && is_string(sc_parse_target('not a site')) && is_string(sc_parse_target('localhost')));
check('ssrf: private and reserved addresses are refused', is_string(sc_resolve('127.0.0.1')) && is_string(sc_resolve('10.0.0.5')) && is_string(sc_resolve('192.168.1.1')) && is_string(sc_resolve('169.254.169.254')) && is_string(sc_resolve('::1')) && is_string(sc_resolve('::ffff:127.0.0.1')) && is_string(sc_resolve('fd00::1')));
check('ssrf: a scan of the metadata address is refused', isset(sc_scan('http://169.254.169.254/latest/meta-data')['error']));
check('ssrf: a scan of localhost by number is refused', isset(sc_scan('127.0.0.1')['error']) && isset(sc_scan('0x7f.1')['error']));
check('ssrf: public addresses pass the range check', sc_public_ip('93.184.216.34') && sc_public_ip('2606:4700::1111'));
putenv('SITECHECK_ALLOW_PRIVATE=1');

$h = fn(array $x) => $x;
$weak = sc_check_headers(['content-security-policy' => ["default-src 'self'; script-src 'unsafe-inline' *"]], true);
check('csp: unsafe-inline and wildcards are weak', $weak[1]['level'] === 'warn');
$nonce = sc_check_headers(['content-security-policy' => ["script-src 'self' 'nonce-abc' 'unsafe-inline'; frame-ancestors 'self'"]], true);
check('csp: a nonce makes unsafe-inline harmless', $nonce[1]['level'] === 'pass');
check('hsts: a short max-age is only a warning', sc_check_headers(['strict-transport-security' => ['max-age=300']], true)[0]['level'] === 'warn');
check('hsts: one year passes', sc_check_headers(['strict-transport-security' => ['max-age=31536000; includeSubDomains']], true)[0]['level'] === 'pass');
check('cookies: all three flags pass', sc_check_cookies(['set-cookie' => ['a=1; Secure; HttpOnly; SameSite=Lax']])[0]['level'] === 'pass');
check('cookies: missing flags are named', str_contains(sc_check_cookies(['set-cookie' => ['sid=1; path=/']])[0]['detail'], 'Secure, HttpOnly, SameSite'));
check('leaks: a version number is flagged, a bare name is not', sc_check_leaks(['server' => ['Apache/2.4.41']])[0]['level'] === 'warn' && sc_check_leaks(['server' => ['nginx']])[0]['level'] === 'pass');
check('grade: all passes make an A, all fails an F', sc_grade([sc_f('a', 'pass', '', '', '', 10)])['grade'] === 'A' && sc_grade([sc_f('a', 'fail', '', '', '', 10)])['grade'] === 'F');

$GLOBALS['sc_tls_probe'] = fn() => true;
$t = sc_check_tls('example.com', null)[0];
check('tls: accepting TLS 1.0/1.1 is a warning that counts', $t['level'] === 'warn' && $t['weight'] === 5 && str_contains($t['fix'], 'TLSv1.2'));
$GLOBALS['sc_tls_probe'] = fn() => false;
$t = sc_check_tls('example.com', null)[0];
check('tls: refusing old versions passes', $t['level'] === 'pass' && $t['weight'] === 5);
$GLOBALS['sc_tls_probe'] = fn() => null;
$t = sc_check_tls('example.com', null)[0];
check('tls: an untestable result is not counted in the grade', $t['level'] === 'warn' && $t['weight'] === 0);
unset($GLOBALS['sc_tls_probe']);

check('dns: the base domain ignores www and knows two-part endings', sc_base_domain('www.example.com') === 'example.com' && sc_base_domain('shop.example.com.ph') === 'example.com.ph' && sc_base_domain('a.b.school.edu.ph') === 'school.edu.ph' && sc_base_domain('example.org') === 'example.org');
$recs = ['TXT:example.com' => [['txt' => 'v=spf1 include:_spf.google.com ~all']], 'TXT:_dmarc.example.com' => [['txt' => 'v=DMARC1; p=reject']], 'CAA:example.com' => [['flags' => 0, 'tag' => 'issue', 'value' => 'letsencrypt.org']]];
$GLOBALS['sc_dns'] = fn($type, $name) => $GLOBALS['t_recs']["$type:$name"] ?? [];
$GLOBALS['t_recs'] = $recs;
$d = array_column(sc_check_dns('www.example.com'), 'level', 'id');
check('dns: good records pass', $d === ['spf' => 'pass', 'dmarc' => 'pass', 'caa' => 'pass'], json_encode($d));
$GLOBALS['t_recs'] = ['TXT:example.com' => [['txt' => 'v=spf1 +all']], 'TXT:_dmarc.example.com' => [['txt' => 'v=DMARC1; p=none']]];
$d = array_column(sc_check_dns('example.com'), 'level', 'id');
check('dns: +all, p=none and no CAA are each a warning', $d === ['spf' => 'warn', 'dmarc' => 'warn', 'caa' => 'warn'], json_encode($d));
$GLOBALS['t_recs'] = [];
$d = sc_check_dns('example.com');
check('dns: missing records are warnings with a fix, never failures', count($d) === 3 && !in_array('fail', array_column($d, 'level'), true) && $d[0]['fix'] !== '' && $d[1]['fix'] !== '');
$GLOBALS['t_recs'] = ['TXT:example.com' => [['txt' => 'v=spf1 -all'], ['txt' => 'v=spf1 a -all']]];
check('dns: two SPF records are flagged', sc_check_dns('example.com')[0]['title'] === 'More than one SPF record');
check('dns: addresses and bare names are skipped', sc_check_dns('127.0.0.1') === [] && sc_check_dns('localhost') === []);
unset($GLOBALS['sc_dns']);
$gradeBefore = sc_grade([sc_f('a', 'pass', '', '', '', 10), sc_f('b', 'warn', '', '', '', 0)]);
check('grade: a zero-weight finding never changes the grade', $gradeBefore['score'] === 100);

function start(string $target, int $port, string $work) {
    $p = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", dirname(__DIR__) . '/tests/target.php'], [0 => ['pipe', 'r'], 1 => ['file', "$work/$target.log", 'a'], 2 => ['file', "$work/$target.log", 'a']], $pipes, null, ['TARGET' => $target] + getenv());
    for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) usleep(100000);
    return $p;
}
$good = start('good', $gp = 19100 + random_int(0, 400), $work);
$bad = start('bad', $bp = 19600 + random_int(0, 400), $work);
try {
    $g = sc_scan("http://127.0.0.1:$gp");
    $b = sc_scan("http://127.0.0.1:$bp");
    check('scan: a plain-http site is told to use https', level($g, 'https') === 'fail');
    check('scan: good site gets its headers credited', level($g, 'csp') === 'pass' && level($g, 'nosniff') === 'pass' && level($g, 'framing') === 'pass' && level($g, 'referrer') === 'pass' && level($g, 'permissions') === 'pass');
    check('scan: good site cookies pass', level($g, 'cookies') === 'pass');
    check('scan: a page that answers 200 everywhere is not a leak', level($g, 'exposed') === 'pass', json_encode(array_column($g['findings'], 'detail', 'id')['exposed'] ?? ''));
    check('scan: security.txt is found', level($g, 'securitytxt') === 'pass');
    check('scan: bad site csp is weak, headers missing', level($b, 'csp') === 'warn' && level($b, 'nosniff') === 'fail' && level($b, 'framing') === 'fail');
    check('scan: bad site cookies and version leak are flagged', level($b, 'cookies') === 'warn' && level($b, 'leaks') === 'warn');
    $exposed = array_column($b['findings'], 'detail', 'id')['exposed'] ?? '';
    check('scan: exposed files are found by content', level($b, 'exposed') === 'fail' && str_contains($exposed, '/.env') && str_contains($exposed, '/.git/HEAD') && str_contains($exposed, '/phpinfo.php') && str_contains($exposed, '/backup.sql'));
    check('scan: secret values never appear in the report', !str_contains(json_encode($b), 'hunter2'));
    check('scan: the good site outscores the bad one', $g['score'] > $b['score'] && $b['grade'] === 'F', "{$g['score']} vs {$b['score']}");
    $redir = sc_front('http', '127.0.0.1', $bp);
    check('scan: redirects are followed to the real page', $redir['status'] === 200);
    $r = sc_request('http', '127.0.0.1', $bp, '/redir');
    check('scan: a redirect on its own is not followed by the request', $r['status'] === 302 && ($r['headers']['location'][0] ?? '') === '/');
    $down = sc_scan('http://127.0.0.1:1');
    check('scan: a site that is down gives a friendly error', isset($down['error']) && !str_contains($down['error'], 'Fatal'));

    $port = 19000 + random_int(0, 99);
    $web = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", '-t', $root], [0 => ['pipe', 'r'], 1 => ['file', "$work/web.log", 'a'], 2 => ['file', "$work/web.log", 'a']], $pipes, $root, ['SITECHECK_ALLOW_PRIVATE' => '1', 'SITECHECK_DATA_DIR' => "$work/data", 'SITECHECK_PER_IP_HOUR' => '3'] + getenv());
    for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) usleep(100000);
    $http = function (string $path, ?array $post = null) use ($port, $work): array {
        $c = curl_init("http://127.0.0.1:$port/$path");
        curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_COOKIEFILE => "$work/cookies", CURLOPT_COOKIEJAR => "$work/cookies", CURLOPT_PROXY => '']);
        if ($post !== null) curl_setopt($c, CURLOPT_POSTFIELDS, http_build_query($post));
        $raw = curl_exec($c); $n = curl_getinfo($c, CURLINFO_HEADER_SIZE);
        $o = ['status' => curl_getinfo($c, CURLINFO_RESPONSE_CODE), 'headers' => substr((string) $raw, 0, $n), 'body' => substr((string) $raw, $n)];
        curl_close($c);
        return $o;
    };
    $csrf = fn(string $html) => preg_match('/name="csrf" value="([0-9a-f]+)"/', $html, $m) ? $m[1] : '';
    $page = $http('');
    check('web: the form loads with strict headers', $page['status'] === 200 && preg_match("/content-security-policy:[^\n]*default-src 'none'/i", $page['headers']) && stripos($page['headers'], 'nosniff') !== false && !str_contains($page['body'], '<script'));
    $token = $csrf($page['body']);
    check('web: a forged form is refused', $http('', ['csrf' => 'wrong', 'site' => "127.0.0.1:$gp", 'own' => '1'])['status'] === 403);
    check('web: the permission box is required', str_contains($http('', ['csrf' => $token, 'site' => "http://127.0.0.1:$gp"])['body'], 'confirm that you own'));
    $res = $http('', ['csrf' => $token, 'site' => "http://127.0.0.1:$bp", 'own' => '1']);
    check('web: a report shows the grade and fixes', $res['status'] === 200 && str_contains($res['body'], 'class="grade"') && str_contains($res['body'], 'How to fix') && str_contains($res['body'], '/.env'));
    check('web: the report never contains a secret value', !str_contains($res['body'], 'hunter2'));
    $xss = $http('', ['csrf' => $token, 'site' => '"><script>alert(1)</script>', 'own' => '1']);
    check('web: what you type is escaped', !str_contains($xss['body'], '<script>alert'));
    $http('', ['csrf' => $token, 'site' => "http://127.0.0.1:$gp", 'own' => '1']);
    $limited = $http('', ['csrf' => $token, 'site' => "http://127.0.0.1:$gp", 'own' => '1']);
    check('web: too many checks are limited', $limited['status'] === 429 && str_contains($limited['body'], 'Too many'));
    $stored = file_get_contents("$work/data/sitecheck.db");
    check('web: the database holds no addresses or sites', !str_contains($stored, '127.0.0.1') && !str_contains($stored, "$bp"));
    check('web: the command line tool is not served', $http('cli.php')['status'] === 404);
    proc_terminate($web); proc_close($web);
    $cli = shell_exec('SITECHECK_ALLOW_PRIVATE=1 ' . PHP_BINARY . ' ' . escapeshellarg("$root/cli.php") . " http://127.0.0.1:$gp --json 2>&1");
    $j = json_decode((string) $cli, true);
    check('cli: json output works', is_array($j) && ($j['grade'] ?? '') !== '' && count($j['findings']) >= 8);
    $cliRun = function (string $extra) use ($root, $gp): int { exec('SITECHECK_ALLOW_PRIVATE=1 ' . PHP_BINARY . ' ' . escapeshellarg("$root/cli.php") . " http://127.0.0.1:$gp $extra >/dev/null 2>&1", $o, $code); return $code; };
    check('cli: --fail-under passes when the score is high enough', $cliRun('--fail-under=0') === 0 && $cliRun('--fail-under=F') === 0);
    check('cli: --fail-under fails when the grade is below the bar, even with no "fix this" finding', $cliRun('--fail-under=100') === 1 && $cliRun('--fail-under=A') === 1);
    check('cli: a bad --fail-under value is an error, not a pass', $cliRun('--fail-under=Z') === 2 && $cliRun('--fail-under=') === 2);
} finally {
    foreach ([$good, $bad] as $p) { proc_terminate($p); proc_close($p); }
    exec('rm -rf ' . escapeshellarg($work));
}
echo "$passed passed, $failed failed\n";
exit($failed ? 1 : 0);
