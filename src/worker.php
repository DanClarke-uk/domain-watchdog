<?php
require_once __DIR__ . '/engine.php';

$db = getDb();
$domains = $db->query("SELECT id, domain FROM domains")->fetchAll();

foreach ($domains as $d) {
    echo "[" . date('Y-m-d H:i:s') . "] Checking {$d['domain']}...\n";
    runCheckForDomain($db, (int)$d['id']);
}
echo "[" . date('Y-m-d H:i:s') . "] Daily check complete.\n";
