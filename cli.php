<?php
// Usage: php cli.php example.com [--json]
declare(strict_types=1);
require __DIR__ . '/lib.php';
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$args = array_slice($argv, 1);
$json = in_array('--json', $args, true);
$site = array_values(array_filter($args, fn($a) => $a[0] !== '-'))[0] ?? null;
if (!$site) { fwrite(STDERR, "Usage: php cli.php example.com [--json]\n"); exit(2); }
$r = sc_scan($site);
if (isset($r['error'])) { fwrite(STDERR, $r['error'] . "\n"); exit(2); }
if ($json) { echo json_encode($r, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n"; }
else {
    echo "{$r['host']}  grade {$r['grade']} ({$r['score']}/100)\n\n";
    foreach ($r['findings'] as $f) {
        $tag = ['fail' => 'FIX ', 'warn' => 'WARN', 'pass' => 'OK  '][$f['level']];
        echo "$tag {$f['title']}\n";
        if ($f['level'] !== 'pass' && $f['detail'] !== '') echo "     {$f['detail']}\n";
    }
}
exit(in_array('fail', array_column($r['findings'], 'level'), true) ? 1 : 0);
