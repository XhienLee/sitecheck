<?php
// Usage: php cli.php example.com [--json] [--fail-under=B]
// Exit code: 0 fine, 1 a problem was found, 2 could not run.
//   Without --fail-under, 1 means at least one "fix this" finding.
//   With --fail-under=B (a letter A-F or a score 0-100), 1 means the grade is below B.
declare(strict_types=1);
require __DIR__ . '/lib.php';
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$args = array_slice($argv, 1);
$json = in_array('--json', $args, true);
$min = null;
foreach ($args as $a) if (str_starts_with($a, '--fail-under')) {
    $v = strtoupper(trim(substr($a, 12), '= '));
    $min = ['A' => 90, 'B' => 80, 'C' => 65, 'D' => 50, 'F' => 0][$v] ?? (ctype_digit($v) && (int) $v <= 100 ? (int) $v : null);
    if ($min === null) { fwrite(STDERR, "--fail-under needs a letter A to F or a score from 0 to 100, for example --fail-under=B\n"); exit(2); }
}
$site = array_values(array_filter($args, fn($a) => $a[0] !== '-'))[0] ?? null;
if (!$site) { fwrite(STDERR, "Usage: php cli.php example.com [--json] [--fail-under=B]\n"); exit(2); }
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
    if (!empty($r['dns'])) {
        echo "\nEmail and DNS (not part of the grade)\n";
        foreach ($r['dns'] as $f) {
            echo ($f['level'] === 'pass' ? 'OK  ' : 'WARN') . " {$f['title']}\n";
            if ($f['level'] !== 'pass' && $f['detail'] !== '') echo "     {$f['detail']}\n";
        }
    }
}
if ($min !== null) exit($r['score'] < $min ? 1 : 0);
exit(in_array('fail', array_column($r['findings'], 'level'), true) ? 1 : 0);
