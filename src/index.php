<?php
require_once __DIR__ . '/engine.php';
$db = getDb();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';

    if ($action === 'add' && !empty($_POST['domain'])) {
        $domain = strtolower(trim(preg_replace('#^https?://#', '', $_POST['domain']), '/'));
        $dkim = trim($_POST['dkim_selector'] ?: 'default');
        $stmt = $db->prepare("INSERT OR IGNORE INTO domains (domain, dkim_selector) VALUES (?, ?)");
        $stmt->execute([$domain, $dkim]);
        if ($id = $db->lastInsertId()) {
            runCheckForDomain($db, (int)$id);
        }
    } elseif ($action === 'check' && !empty($_POST['id'])) {
        runCheckForDomain($db, (int)$_POST['id']);
    } elseif ($action === 'check_all') {
        foreach ($db->query("SELECT id FROM domains")->fetchAll() as $d) {
            runCheckForDomain($db, (int)$d['id']);
        }
    } elseif ($action === 'approve_baseline' && !empty($_POST['id'])) {
        $id = (int)$_POST['id'];
        $db->prepare("UPDATE domains SET baseline_json = latest_json, status = 'ok' WHERE id = ?")->execute([$id]);
        $db->prepare("UPDATE alerts SET acknowledged = 1 WHERE domain_id = ?")->execute([$id]);
    } elseif ($action === 'delete' && !empty($_POST['id'])) {
        $db->prepare("DELETE FROM domains WHERE id = ?")->execute([(int)$_POST['id']]);
    }

    header("Location: /");
    exit;
}

$domains = $db->query("SELECT * FROM domains ORDER BY status = 'changed' DESC, domain ASC")->fetchAll();
$alerts = $db->query("SELECT a.*, d.domain FROM alerts a JOIN domains d ON a.domain_id = d.id WHERE a.acknowledged = 0 ORDER BY a.created_at DESC")->fetchAll();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Domain Watchdog</title>
    <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4"></script>
</head>
<body class="bg-slate-900 text-slate-100 min-h-screen p-6">
<div class="max-w-6xl mx-auto space-y-8">

    <div class="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 border-b border-slate-800 pb-6">
        <div>
            <h1 class="text-2xl font-bold text-white">Domain Watchdog</h1>
            <p class="text-slate-400 text-sm">Monitoring DNS, Email Security, SSL/TLS, and HTTP Security Headers</p>
        </div>
        <form method="POST" class="flex gap-2">
            <input type="hidden" name="action" value="check_all">
            <button class="bg-slate-800 hover:bg-slate-700 border border-slate-700 px-4 py-2 rounded text-sm font-medium transition">
                Run All Checks Now
            </button>
        </form>
    </div>

    <?php if (!empty($alerts)): ?>
    <div class="bg-red-950/60 border border-red-800 rounded-lg p-5 space-y-4">
        <h2 class="text-red-400 font-semibold flex items-center gap-2">
            <span>⚠️ Unacknowledged Configuration Changes (<?= count($alerts) ?>)</span>
        </h2>
        <?php foreach ($alerts as $alert): ?>
        <div class="bg-slate-900/90 border border-red-900/50 rounded p-4">
            <div class="flex justify-between items-center mb-2">
                <a href="/domain.php?id=<?= $alert['domain_id'] ?>" class="font-bold text-white hover:underline">
                    <?= htmlspecialchars($alert['domain']) ?>
                </a>
                <span class="text-xs text-slate-400"><?= $alert['created_at'] ?> UTC</span>
            </div>
            <pre class="text-xs text-red-300 bg-black/40 p-3 rounded overflow-x-auto whitespace-pre-wrap"><?= htmlspecialchars($alert['diff_summary']) ?></pre>
            <form method="POST" class="mt-3">
                <input type="hidden" name="action" value="approve_baseline">
                <input type="hidden" name="id" value="<?= $alert['domain_id'] ?>">
                <button class="bg-red-700 hover:bg-red-600 text-white text-xs px-3 py-1.5 rounded font-medium">
                    Acknowledge & Set as New Baseline
                </button>
            </form>
        </div>
        <?php endforeach; ?>
    </div>
    <?php endif; ?>

    <form method="POST" class="bg-slate-800/50 border border-slate-800 p-4 rounded-lg flex flex-wrap gap-3 items-end">
        <input type="hidden" name="action" value="add">
        <div class="flex-1 min-w-[200px]">
            <label class="block text-xs text-slate-400 mb-1">Domain Name</label>
            <input type="text" name="domain" placeholder="example.com" required
                   class="w-full bg-slate-900 border border-slate-700 rounded px-3 py-2 text-sm text-white focus:outline-none focus:border-blue-500">
        </div>
        <div class="w-48">
            <label class="block text-xs text-slate-400 mb-1">DKIM Selector</label>
            <input type="text" name="dkim_selector" placeholder="default (e.g. google, s1)"
                   class="w-full bg-slate-900 border border-slate-700 rounded px-3 py-2 text-sm text-white focus:outline-none focus:border-blue-500">
        </div>
        <button class="bg-blue-600 hover:bg-blue-500 text-white px-5 py-2 rounded text-sm font-medium transition">
            + Add & Baseline
        </button>
    </form>

    <div class="bg-slate-800/40 border border-slate-800 rounded-lg overflow-hidden">
        <table class="w-full text-left text-sm">
            <thead class="bg-slate-800/80 text-slate-400 text-xs uppercase">
                <tr>
                    <th class="p-4">Domain</th>
                    <th class="p-4">Score</th>
                    <th class="p-4">Watch Status</th>
                    <th class="p-4">SSL Expiry</th>
                    <th class="p-4">Last Checked</th>
                    <th class="p-4 text-right">Actions</th>
                </tr>
            </thead>
            <tbody class="divide-y divide-slate-800">
                <?php foreach ($domains as $d):
                    $latest = json_decode($d['latest_json'] ?? '{}', true);
                    $audit = evaluateDomainHealth($latest, $d['domain']);
                    $sslExpiry = $latest['ssl']['valid_to'] ?? ($latest['ssl']['error'] ?? 'N/A');
                    $daysLeft = $latest['ssl']['days_left'] ?? null;
                ?>
                <tr class="hover:bg-slate-800/30">
                    <td class="p-4 font-medium text-white">
                        <a href="/domain.php?id=<?= $d['id'] ?>" class="text-blue-400 hover:text-blue-300 hover:underline font-semibold">
                            <?= htmlspecialchars($d['domain']) ?>
                        </a>
                        <span class="block text-xs text-slate-500">DKIM: <?= htmlspecialchars($d['dkim_selector']) ?></span>
                    </td>
                    <td class="p-4">
                        <a href="/domain.php?id=<?= $d['id'] ?>" class="inline-flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 border border-slate-700 px-2.5 py-1 rounded text-xs font-bold">
                            <span class="<?= $audit['score'] >= 80 ? 'text-emerald-400' : ($audit['score'] >= 60 ? 'text-amber-400' : 'text-red-400') ?>">
                                <?= $audit['grade'] ?>
                            </span>
                            <span class="text-slate-300"><?= $audit['score'] ?>%</span>
                        </a>
                    </td>
                    <td class="p-4">
                        <?php if ($d['status'] === 'ok'): ?>
                            <span class="bg-emerald-950 text-emerald-400 border border-emerald-800 px-2.5 py-0.5 rounded-full text-xs">Healthy</span>
                        <?php elseif ($d['status'] === 'changed'): ?>
                            <span class="bg-red-950 text-red-400 border border-red-800 px-2.5 py-0.5 rounded-full text-xs">Changed</span>
                        <?php else: ?>
                            <span class="bg-slate-800 text-slate-400 px-2.5 py-0.5 rounded-full text-xs">Pending</span>
                        <?php endif; ?>
                    </td>
                    <td class="p-4 text-slate-300 text-xs">
                        <?= htmlspecialchars($sslExpiry) ?>
                        <?php if ($daysLeft !== null): ?>
                            <span class="block text-slate-500">(<?= $daysLeft ?> days)</span>
                        <?php endif; ?>
                    </td>
                    <td class="p-4 text-slate-400 text-xs"><?= $d['last_checked'] ?? 'Never' ?></td>
                    <td class="p-4 text-right space-x-2">
                        <a href="/domain.php?id=<?= $d['id'] ?>" class="text-xs bg-slate-800 hover:bg-slate-700 px-2.5 py-1.5 rounded inline-block">Report</a>
                        <form method="POST" class="inline">
                            <input type="hidden" name="action" value="check">
                            <input type="hidden" name="id" value="<?= $d['id'] ?>">
                            <button class="text-xs bg-blue-900/60 hover:bg-blue-800 text-blue-200 px-2.5 py-1.5 rounded">Check</button>
                        </form>
                        <form method="POST" class="inline" onsubmit="return confirm('Remove this domain?');">
                            <input type="hidden" name="action" value="delete">
                            <input type="hidden" name="id" value="<?= $d['id'] ?>">
                            <button class="text-xs text-slate-500 hover:text-red-400 px-1.5 py-1.5">✕</button>
                        </form>
                    </td>
                </tr>
                <?php endforeach; ?>

                <?php if (empty($domains)): ?>
                <tr><td colspan="6" class="p-8 text-center text-slate-500">No domains added yet. Add one above to establish your first baseline.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>
</body>
</html>
