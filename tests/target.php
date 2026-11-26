<?php
$bad = getenv('TARGET') === 'bad';
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($bad) {
    header('X-Powered-By: PHP/7.4.3');
    header('Server: Apache/2.4.41 (Ubuntu)');
    header('Set-Cookie: PHPSESSID=abc; path=/');
    if ($path === '/.env') { echo "DB_PASSWORD=hunter2\nAPP_KEY=base64:abc\n"; return; }
    if ($path === '/.git/HEAD') { echo "ref: refs/heads/main\n"; return; }
    if ($path === '/phpinfo.php') { echo '<title>phpinfo()</title>PHP Version 7.4.3'; return; }
    if ($path === '/backup.sql') { echo 'CREATE TABLE users (id int);'; return; }
    header('Content-Security-Policy: default-src * \'unsafe-inline\' \'unsafe-eval\'');
} else {
    header("Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'");
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: camera=()');
    header('Set-Cookie: sid=1; Secure; HttpOnly; SameSite=Lax; path=/');
    if ($path === '/.well-known/security.txt') { echo "Contact: mailto:a@example.com\n"; return; }
    echo '<!doctype html><title>Welcome</title><p>Hello. KEY=value is just text? No: starts mid-line.';
    return;
}
if ($path === '/redir') { header('Location: /', true, 302); return; }
echo '<!doctype html><title>Old site</title>';
