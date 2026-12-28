<?php
session_start();
require_once __DIR__ . '/engine.php';

$db = getDb();
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]) ?? 0;

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
session_write_close();                 // don't block other pages while a check runs

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $id > 0) {
    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['csrf_token'], $token)) {
        http_response_code(403);
        exit('Invalid CSRF token');
    }

    $action = $_POST['action'] ?? '';
    if ($action === 'check') {
        runCheckForDomain($db, $id);
    } elseif ($action === 'approve_baseline') {
        $db->beginTransaction();
        try {
            $db->prepare("UPDATE domains SET baseline_json = latest_json, status = 'ok' WHERE id = ?")->execute([$id]);
            $db->prepare("UPDATE alerts SET acknowledged = 1 WHERE domain_id = ?")->execute([$id]);
            $db->commit();
        } catch (Throwable $e) {
            $db->rollBack();
            throw $e;
        }
    } elseif ($action === 'update_group') {
        $gid = (int)($_POST['group_id'] ?? 0);
        $db->prepare("UPDATE domains SET group_id = ? WHERE id = ?")->execute([$gid > 0 ? $gid : null, $id]);
    } elseif ($action === 'update_selector') {
        $selector = trim((string)($_POST['dkim_selector'] ?? ''));
        if (isValidDkimSelector($selector)) {
            $db->prepare("UPDATE domains SET dkim_selector = ? WHERE id = ?")->execute([$selector, $id]);
        }
    }

    header("Location: /domain.php?id=" . $id, true, 303);
    exit;
}

$stmt = $db->prepare("SELECT * FROM domains WHERE id = ?");
$stmt->execute([$id]);
$domain = $stmt->fetch();
if (!$domain) {
    header("Location: /", true, 303);
    exit;
}

$latest = json_decode($domain['latest_json'] ?? '{}', true);
if (!is_array($latest)) {
    $latest = [];
}

$audit = evaluateDomainHealth($latest, $domain['domain']);
$groups = $db->query("SELECT * FROM domain_groups ORDER BY name COLLATE NOCASE")->fetchAll();
$groupName = null;
foreach ($groups as $g) {
    if ((int)$g['id'] === (int)($domain['group_id'] ?? 0)) {
        $groupName = $g['name'];
    }
}
$grouped = [];
foreach ($audit['checks'] ?? [] as $c) {
    $grouped[$c['category'] ?? 'General'][] = $c;
}

$registration = $latest['registration'] ?? [];
$age = domainAge($registration['created_at'] ?? null);

$score = max(0, min(100, (float)($audit['score'] ?? 0)));
$gradeColors = [
    'A' => 'text-emerald-400 border-emerald-500 bg-emerald-950/50',
    'B' => 'text-lime-400 border-lime-500 bg-lime-950/50',
    'C' => 'text-amber-400 border-amber-500 bg-amber-950/50',
    'D' => 'text-orange-400 border-orange-500 bg-orange-950/50',
    'F' => 'text-red-400 border-red-500 bg-red-950/50',
];
$badgeStyle = $gradeColors[$audit['grade'] ?? 'F'] ?? $gradeColors['F'];
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= htmlspecialchars($domain['domain']) ?> — Security Audit</title>
    <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4"></script>
</head>
<body class="bg-slate-900 text-slate-100 min-h-screen p-6">
<div class="max-w-5xl mx-auto space-y-8">
    <!-- Top Breadcrumb & Actions -->
    <div data-live="head" class="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 border-b border-slate-800 pb-6">
        <div>
            <a href="/" class="text-xs text-blue-400 hover:underline">&larr; Back to Dashboard</a>
            <h1 class="text-2xl font-bold text-white mt-1"><?= htmlspecialchars($domain['domain']) ?></h1>
            <p class="text-xs text-slate-400">
                Group: <a href="/?group=<?= $groupName !== null ? (int)$domain['group_id'] : 'none' ?>" class="text-slate-200 hover:underline"><?= htmlspecialchars($groupName ?? 'Ungrouped') ?></a> &bull;
                DKIM Selector: <span class="text-slate-200"><?= htmlspecialchars($domain['dkim_selector']) ?></span> &bull;
                Last Checked: <span class="text-slate-200"><?= htmlspecialchars((string)($domain['last_checked'] ?? 'Never'), ENT_QUOTES, 'UTF-8') ?> UTC</span>
            </p>
            <p class="text-xs text-slate-400 mt-1">
                Domain Age: <span class="text-slate-200"><?= $age ? htmlspecialchars("{$age['text']} (registered {$registration['created_at']})") : 'Unknown' ?></span> &bull;
                Registrar: <span class="text-slate-200"><?= htmlspecialchars($registration['registrar'] ?? 'Unknown') ?></span>
                <?php if ($age && $age['days'] < NEW_DOMAIN_DAYS): ?>
                <span class="ml-1 bg-amber-950 text-amber-400 border border-amber-800 px-2 py-0.5 rounded font-medium">Registered in the last <?= NEW_DOMAIN_DAYS ?> days</span>
                <?php endif; ?>
            </p>
        </div>
        <div class="flex gap-2">
            <?php if ($domain['status'] === 'changed'): ?>
            <form method="POST">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token'], ENT_QUOTES, 'UTF-8') ?>">
                <input type="hidden" name="action" value="approve_baseline">
                <button class="bg-red-700 hover:bg-red-600 text-white px-4 py-2 rounded text-sm font-medium">
                    Approve New Baseline
                </button>
            </form>
            <?php endif; ?>
            <form method="POST" id="run-check">
                <input type="hidden" name="action" value="check">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token'], ENT_QUOTES, 'UTF-8') ?>">
                <button class="bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white px-4 py-2 rounded text-sm font-medium">
                    Run Check Now
                </button>
            </form>
        </div>
    </div>

    <!-- Progress of a check started from this page -->
    <div id="check-progress" hidden class="space-y-2 bg-blue-950/40 border border-blue-900 rounded-lg px-3 py-2 text-sm text-blue-200">
        <p id="check-text" role="status"></p>
        <div id="check-bar" role="progressbar" aria-label="Domain check" class="h-2 bg-blue-500 rounded-full animate-pulse"></div>
    </div>

    <?php $stale = staleParts($latest); ?>
    <div data-live="stale" <?= $stale ? '' : 'hidden' ?> class="bg-amber-950/30 border border-amber-900/50 rounded-xl px-4 py-3 text-sm text-amber-300/90">
        The last check couldn't fetch: <?= htmlspecialchars(implode(', ', $stale)) ?>. Showing the last known values for these.
    </div>

    <!-- Group Assignment -->
    <div class="bg-slate-800/40 border border-slate-800 rounded-xl p-6">
        <h2 class="text-lg font-semibold text-white mb-4">Group</h2>
        <form method="POST" class="flex flex-col sm:flex-row gap-4">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token'], ENT_QUOTES, 'UTF-8') ?>">
            <input type="hidden" name="action" value="update_group">
            <select name="group_id" class="flex-1 bg-slate-800 border border-slate-700 rounded px-4 py-2 text-white focus:outline-none focus:ring-2 focus:ring-blue-500">
                <option value="">No group</option>
                <?php foreach ($groups as $g): ?>
                    <option value="<?= (int)$g['id'] ?>" <?= (int)$g['id'] === (int)($domain['group_id'] ?? 0) ? 'selected' : '' ?>><?= htmlspecialchars($g['name']) ?></option>
                <?php endforeach; ?>
            </select>
            <button type="submit" class="bg-blue-600 hover:bg-blue-500 text-white px-6 py-2 rounded font-medium transition-colors">
                Save Group
            </button>
        </form>
        <?php if (empty($groups)): ?>
            <p class="text-xs text-slate-500 mt-2">No groups yet. Create one under "Manage groups" on the dashboard.</p>
        <?php endif; ?>
    </div>

    <!-- DKIM Selector Update Form -->
    <div class="bg-slate-800/40 border border-slate-800 rounded-xl p-6">
        <h2 class="text-lg font-semibold text-white mb-4">Update DKIM Selector</h2>
        <form method="POST" class="flex flex-col sm:flex-row gap-4">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token'], ENT_QUOTES, 'UTF-8') ?>">
            <input type="hidden" name="action" value="update_selector">
            <input
                type="text"
                name="dkim_selector"
                value="<?= htmlspecialchars($domain['dkim_selector']) ?>"
                placeholder="Enter new DKIM selector"
                class="flex-1 bg-slate-800 border border-slate-700 rounded px-4 py-2 text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-500"
            >
            <button
                type="submit"
                class="bg-blue-600 hover:bg-blue-500 text-white px-6 py-2 rounded font-medium transition-colors"
            >
                Update Selector
            </button>
        </form>
    </div>

    <div data-live="results" class="space-y-8">
    <!-- Score Summary Card -->
    <div class="bg-slate-800/40 border border-slate-800 rounded-xl p-6 flex flex-col sm:flex-row items-center gap-6">
        <div class="w-24 h-24 rounded-2xl border-2 flex flex-col items-center justify-center shrink-0 <?= $badgeStyle ?>">
            <span class="text-4xl font-extrabold"><?= $audit['grade'] ?></span>
            <span class="text-xs font-semibold"><?= $audit['score'] ?>/100</span>
        </div>
        <div class="space-y-2 text-center sm:text-left flex-1">
            <h2 class="text-lg font-semibold text-white">Security & Configuration Posture</h2>
            <p class="text-sm text-slate-400">
                Scored <strong class="text-white"><?= $audit['earned'] ?></strong> out of <strong class="text-white"><?= $audit['max'] ?></strong> possible points across DNS, SSL/TLS, Email Authentication, Web Security Headers and Blocklist Reputation.
            </p>
            <div class="w-full bg-slate-800 h-2.5 rounded-full overflow-hidden mt-2">
                <div class="h-full <?= $audit['score'] >= 80 ? 'bg-emerald-500' : ($audit['score'] >= 60 ? 'bg-amber-500' : 'bg-red-500') ?>"
                     style="width: <?= $audit['score'] ?>%"></div>
            </div>
        </div>
    </div>
    <!-- Category Breakdowns & Recommendations -->
    <?php foreach ($grouped as $category => $items): ?>
    <div class="bg-slate-800/40 border border-slate-800 rounded-xl overflow-hidden">
        <div class="bg-slate-800/80 px-5 py-3 border-b border-slate-800 flex justify-between items-center">
            <h3 class="font-semibold text-white text-sm uppercase tracking-wider"><?= htmlspecialchars($category) ?></h3>
            <span class="text-xs text-slate-400">
                <?= array_sum(array_column($items, 'points')) ?> / <?= array_sum(array_column($items, 'max_points')) ?> pts
            </span>
        </div>
        <div class="divide-y divide-slate-800/80">
            <?php foreach ($items as $check): ?>
            <div class="p-5 flex flex-col md:flex-row md:items-start justify-between gap-4">
                <div class="space-y-1.5 flex-1">
                    <div class="flex items-center gap-2.5">
                        <?php if ($check['status'] === 'pass'): ?>
                            <span class="bg-emerald-950 text-emerald-400 border border-emerald-800 text-xs px-2 py-0.5 rounded font-medium">PASS</span>
                        <?php elseif ($check['status'] === 'warn'): ?>
                            <span class="bg-amber-950 text-amber-400 border border-amber-800 text-xs px-2 py-0.5 rounded font-medium">WARN</span>
                        <?php else: ?>
                            <span class="bg-red-950 text-red-400 border border-red-800 text-xs px-2 py-0.5 rounded font-medium">FAIL</span>
                        <?php endif; ?>
                        <span class="font-medium text-white"><?= htmlspecialchars($check['name']) ?></span>
                    </div>
                    <p class="text-xs font-mono text-slate-300 bg-black/30 px-2.5 py-1.5 rounded break-all">
                        <?= htmlspecialchars($check['value']) ?>
                    </p>
                    <?php if (!empty($check['recommendation'])): ?>
                    <div class="text-xs text-amber-300/90 bg-amber-950/30 border border-amber-900/50 rounded px-3 py-2 mt-2">
                        <strong>Recommendation:</strong> <?= htmlspecialchars($check['recommendation']) ?>
                        <?php if ($check['fix']): ?>
                        <a href="<?= htmlspecialchars($check['fix']['url']) ?>" target="_blank" rel="noopener noreferrer" class="block w-fit mt-1.5 font-medium text-blue-400 hover:underline">Fix in Cloudflare: <?= htmlspecialchars($check['fix']['label']) ?> &rarr;</a>
                        <?php endif; ?>
                    </div>
                    <?php endif; ?>
                </div>
                <div class="text-xs text-slate-400 shrink-0 font-mono">
                    +<?= $check['points'] ?>/<?= $check['max_points'] ?> pts
                </div>
            </div>
            <?php endforeach; ?>
        </div>
    </div>
    <?php endforeach; ?>
    <!-- Raw State Collapsible -->
    <details class="bg-slate-800/30 border border-slate-800 rounded-xl p-4">
        <summary class="cursor-pointer text-sm font-medium text-slate-300 hover:text-white">
            View Raw Captured Snapshot (JSON)
        </summary>
        <pre class="mt-4 text-xs bg-black/50 p-4 rounded overflow-auto max-h-96 text-emerald-300"><?= htmlspecialchars($domain['latest_json'] ?? '{}') ?></pre>
    </details>
    </div>
</div>
<script>
// Run the check in the background, then swap in the new results. Anything typed in the forms is kept.
document.addEventListener('submit', async event => {
    const form = event.target;
    if (form.id !== 'run-check') return;
    event.preventDefault();
    const progress = document.getElementById('check-progress');
    const text = document.getElementById('check-text');
    const bar = document.getElementById('check-bar');
    const button = form.querySelector('button');
    button.disabled = true;
    progress.hidden = bar.hidden = false;
    text.textContent = 'Checking DNS, SSL, web and blocklists…';
    try {
        const res = await fetch(location.href, {method: 'POST', body: new URLSearchParams(new FormData(form))});
        const page = new DOMParser().parseFromString(await res.text(), 'text/html');
        if (!res.ok || !res.redirected || !page.querySelector('[data-live="results"]')) throw new Error('Check failed');
        for (const region of document.querySelectorAll('[data-live]')) {
            region.replaceWith(page.querySelector(`[data-live="${region.dataset.live}"]`));
        }
        text.textContent = 'Check finished.';
    } catch {
        text.textContent = "Couldn't run the check. Reload the page and try again.";
        button.disabled = false;
    }
    bar.hidden = true;
});
</script>
</body>
</html>
