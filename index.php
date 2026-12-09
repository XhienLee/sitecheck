<?php
declare(strict_types=1);
require __DIR__ . '/lib.php';

header("Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
header('Cross-Origin-Opener-Policy: same-origin');
header('Cache-Control: no-store');
if (kit_is_https()) header('Strict-Transport-Security: max-age=31536000');

session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax', 'secure' => kit_is_https()]);
session_start();
$_SESSION['csrf'] ??= bin2hex(random_bytes(16));

function h(string $s): string { return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }

$error = '';
$report = null;
$typed = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $typed = substr((string) ($_POST['site'] ?? ''), 0, 300);
    if (!hash_equals($_SESSION['csrf'], (string) ($_POST['csrf'] ?? ''))) {
        http_response_code(403);
        $error = 'The form expired. Please try again.';
    } elseif (empty($_POST['own'])) {
        $error = 'Please confirm that you own this site or have permission to check it.';
    } else {
        try {
            if (!sc_allow(kit_client_ip())) {
                http_response_code(429);
                $error = 'Too many checks from your network. Please try again in an hour.';
            } else {
                set_time_limit(60);
                $r = sc_scan($typed);
                if (isset($r['error'])) $error = $r['error']; else $report = $r;
            }
        } catch (Throwable $e) {
            error_log('sitecheck: ' . $e->getMessage());
            http_response_code(500);
            $error = 'Something went wrong on our side. Please try again later.';
        }
    }
}
$labels = ['fail' => 'Fix this', 'warn' => 'Could be better', 'pass' => 'Good'];
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Sitecheck: free website security check</title>
<meta name="description" content="Enter a website address and get a plain-English security report with a grade and how to fix each problem.">
<link rel="stylesheet" href="app.css">
</head>
<body>
<header class="bar"><a class="brand" href="./">Sitecheck</a></header>
<main class="page">
<?php if (!$report): ?>
    <h1>Is your website <span class="mark">secure</span>?</h1>
    <p class="lead">Type your address. In a few seconds you get a grade and a plain-English list of what to fix. Nothing is installed and nothing on your site is changed.</p>
    <form method="post" class="card" novalidate>
        <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
        <label class="label" for="site">Website address</label>
        <input class="input" id="site" name="site" value="<?= h($typed) ?>" placeholder="example.com" autocomplete="url" inputmode="url" autocapitalize="off" spellcheck="false" required>
        <?php if ($error): ?><p class="error" role="alert"><?= h($error) ?></p><?php endif; ?>
        <label class="check"><input type="checkbox" name="own" value="1"<?= !empty($_POST['own']) ? ' checked' : '' ?>> I own this site or have permission to check it</label>
        <button class="btn" type="submit">Check my site</button>
    </form>
    <section class="split">
        <div><h2>What we look at</h2><ul class="ticks">
            <li>HTTPS and the security certificate</li>
            <li>The security settings your site tells browsers to use</li>
            <li>Old TLS versions, cookies, and software versions the server reveals</li>
            <li>Email and DNS records: SPF, DMARC and CAA (shown apart from the grade)</li>
            <li>Private files left public, like <code>.env</code> and <code>.git</code></li>
        </ul></div>
        <div><h2>What we don't do</h2><ul class="ticks">
            <li>No logins, no guessing passwords, no attacks</li>
            <li>About 20 ordinary page requests, then we stop</li>
            <li>We don't keep your results or your address</li>
        </ul></div>
    </section>
<?php else: ?>
    <p class="back"><a href="./">&larr; Check another site</a></p>
    <section class="hero g-<?= strtolower($report['grade']) ?>">
        <div class="grade" aria-label="Grade <?= h($report['grade']) ?>"><?= h($report['grade']) ?></div>
        <div>
            <h1><?= h($report['host']) ?></h1>
            <p class="lead"><?= (int) $report['score'] ?> out of 100.
            <?php $c = array_count_values(array_column($report['findings'], 'level')); ?>
            <?= (int) ($c['fail'] ?? 0) ?> to fix, <?= (int) ($c['warn'] ?? 0) ?> that could be better, <?= (int) ($c['pass'] ?? 0) ?> good.</p>
        </div>
    </section>
    <?php foreach (['fail', 'warn', 'pass'] as $lvl): $items = array_filter($report['findings'], fn($f) => $f['level'] === $lvl); if (!$items) continue; ?>
        <h2 class="group"><?= h($labels[$lvl]) ?></h2>
        <?php foreach ($items as $f): ?>
        <article class="item <?= $lvl ?>">
            <h3><?= h($f['title']) ?></h3>
            <?php if ($f['detail'] !== ''): ?><p><?= h($f['detail']) ?></p><?php endif; ?>
            <?php if ($f['fix'] !== '' && $lvl !== 'pass'): ?><p class="fixlabel">How to fix</p><pre><?= h($f['fix']) ?></pre><?php endif; ?>
        </article>
        <?php endforeach; ?>
    <?php endforeach; ?>
    <?php if (!empty($report['dns'])): ?>
        <h2 class="group">Email and DNS <span class="muted">(not part of the grade)</span></h2>
        <?php foreach ($report['dns'] as $f): $lvl = $f['level'] === 'pass' ? 'pass' : 'warn'; ?>
        <article class="item <?= $lvl ?>">
            <h3><?= h($f['title']) ?></h3>
            <?php if ($f['detail'] !== ''): ?><p><?= h($f['detail']) ?></p><?php endif; ?>
            <?php if ($f['fix'] !== '' && $lvl !== 'pass'): ?><p class="fixlabel">How to fix</p><pre><?= h($f['fix']) ?></pre><?php endif; ?>
        </article>
        <?php endforeach; ?>
    <?php endif; ?>
    <p class="note">This is a quick outside check of the front page. It is not a full security audit. A good grade does not mean the site cannot be hacked.</p>
<?php endif; ?>
</main>
<footer class="footer"><div class="footer-in"><span>Sitecheck is free and open source.</span></div></footer>
</body>
</html>
