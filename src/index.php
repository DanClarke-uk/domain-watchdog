<?php
require_once __DIR__ . '/engine.php';
$db = getDb();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';
    $groupIdOrNull = function ($v): ?int {
        $v = (int)($v ?? 0);
        return $v > 0 ? $v : null;
    };

    if ($action === 'add' && !empty($_POST['domain'])) {
        $domain = strtolower(trim(preg_replace('#^https?://#', '', $_POST['domain']), '/'));
        $dkim = trim($_POST['dkim_selector'] ?: 'default');
        $stmt = $db->prepare("INSERT OR IGNORE INTO domains (domain, dkim_selector, group_id) VALUES (?, ?, ?)");
        $stmt->execute([$domain, $dkim, $groupIdOrNull($_POST['group_id'] ?? null)]);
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
    } elseif ($action === 'set_group' && !empty($_POST['id'])) {
        $db->prepare("UPDATE domains SET group_id = ? WHERE id = ?")
            ->execute([$groupIdOrNull($_POST['group_id'] ?? null), (int)$_POST['id']]);
    } elseif ($action === 'add_group' && trim($_POST['name'] ?? '') !== '') {
        $db->prepare("INSERT OR IGNORE INTO domain_groups (name) VALUES (?)")->execute([trim($_POST['name'])]);
    } elseif ($action === 'rename_group' && !empty($_POST['group_id']) && trim($_POST['name'] ?? '') !== '') {
        $db->prepare("UPDATE OR IGNORE domain_groups SET name = ? WHERE id = ?")
            ->execute([trim($_POST['name']), (int)$_POST['group_id']]);
    } elseif ($action === 'delete_group' && !empty($_POST['group_id'])) {
        $gid = (int)$_POST['group_id'];
        $db->prepare("UPDATE domains SET group_id = NULL WHERE group_id = ?")->execute([$gid]);
        $db->prepare("DELETE FROM domain_groups WHERE id = ?")->execute([$gid]);
    }

    // Keep the current filter/sort after an action
    $back = $_POST['return_to'] ?? '/';
    header("Location: " . (str_starts_with($back, '/') && !str_starts_with($back, '//') ? $back : '/'));
    exit;
}

$groups = $db->query("SELECT * FROM domain_groups ORDER BY name COLLATE NOCASE")->fetchAll();
$groupNames = array_column($groups, 'name', 'id');

$filter = $_GET['group'] ?? 'all';               // 'all', 'none' or a group id
$sort = ($_GET['sort'] ?? 'score') === 'name' ? 'name' : 'score';
$lowOnly = !empty($_GET['low']);
$returnTo = $_SERVER['REQUEST_URI'] ?? '/';

// Evaluate every domain once; reused by the group cards and the table
$all = [];
foreach ($db->query("SELECT * FROM domains")->fetchAll() as $d) {
    $latest = json_decode($d['latest_json'] ?? '', true);
    $hasData = is_array($latest) && !empty($latest);
    $audit = $hasData ? evaluateDomainHealth($latest, $d['domain']) : null;
    $fails = $audit ? array_values(array_filter($audit['checks'], fn($c) => $c['status'] === 'fail')) : [];
    $all[] = $d + [
        'latest' => $hasData ? $latest : [],
        'audit' => $audit,
        'score' => $audit['score'] ?? null,
        'fails' => $fails,
        'listed' => $latest['reputation']['listed_on'] ?? [],
    ];
}

// Group summaries
$groupRows = [];
foreach ($groups as $g) {
    $members = array_filter($all, fn($d) => (int)$d['group_id'] === (int)$g['id']);
    $groupRows[] = ['key' => (string)$g['id'], 'name' => $g['name']] + summariseGroup(array_values($members));
}
$ungrouped = array_values(array_filter($all, fn($d) => empty($d['group_id'])));
if (!empty($ungrouped) && !empty($groups)) {
    $groupRows[] = ['key' => 'none', 'name' => 'Ungrouped'] + summariseGroup($ungrouped);
}
$overall = summariseGroup($all);
$changedCount = count(array_filter($all, fn($d) => $d['status'] === 'changed'));
$listedCount = count(array_filter($all, fn($d) => !empty($d['listed'])));

// Filter + sort the table
$domains = array_values(array_filter($all, function ($d) use ($filter, $lowOnly) {
    if ($filter === 'none' && !empty($d['group_id'])) return false;
    if ($filter !== 'all' && $filter !== 'none' && (int)$d['group_id'] !== (int)$filter) return false;
    if ($lowOnly && ($d['score'] === null || $d['score'] >= LOW_SCORE_THRESHOLD)) return false;
    return true;
}));
usort($domains, function ($a, $b) use ($sort) {
    // Changed domains always first
    $c = ($b['status'] === 'changed') <=> ($a['status'] === 'changed');
    if ($c !== 0) return $c;
    if ($sort === 'score') {
        $c = ($a['score'] ?? 101) <=> ($b['score'] ?? 101);   // lowest first, unscored last
        if ($c !== 0) return $c;
    }
    return strcmp($a['domain'], $b['domain']);
});

$alerts = $db->query("SELECT a.*, d.domain FROM alerts a JOIN domains d ON a.domain_id = d.id WHERE a.acknowledged = 0 ORDER BY a.created_at DESC")->fetchAll();

function qs(array $overrides): string
{
    $q = array_merge(['group' => $_GET['group'] ?? 'all', 'sort' => $_GET['sort'] ?? 'score', 'low' => $_GET['low'] ?? ''], $overrides);
    $q = array_filter($q, fn($v) => $v !== '' && $v !== null);
    if (($q['group'] ?? '') === 'all') unset($q['group']);
    if (($q['sort'] ?? '') === 'score') unset($q['sort']);
    return '/' . ($q ? '?' . http_build_query($q) : '');
}
function scoreText(?int $s): string
{
    if ($s === null) return 'text-slate-500';
    return $s >= 80 ? 'text-emerald-400' : ($s >= LOW_SCORE_THRESHOLD ? 'text-amber-400' : 'text-red-400');
}
function scoreBar(?int $s): string
{
    if ($s === null) return 'bg-slate-600';
    return $s >= 80 ? 'bg-emerald-500' : ($s >= LOW_SCORE_THRESHOLD ? 'bg-amber-500' : 'bg-red-500');
}
function h($v): string
{
    return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
}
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
            <p class="text-slate-400 text-sm">Monitoring DNS, Email Security, SSL/TLS, HTTP Security Headers and Blocklist Reputation</p>
        </div>
        <form method="POST" class="flex gap-2">
            <input type="hidden" name="action" value="check_all">
            <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
            <button class="bg-slate-800 hover:bg-slate-700 border border-slate-700 px-4 py-2 rounded text-sm font-medium transition">
                Run All Checks Now
            </button>
        </form>
    </div>

    <!-- Overview strip -->
    <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div class="bg-slate-800/40 border border-slate-800 rounded-lg p-4">
            <div class="text-xs text-slate-400 uppercase">Domains</div>
            <div class="text-2xl font-bold text-white"><?= count($all) ?></div>
        </div>
        <div class="bg-slate-800/40 border border-slate-800 rounded-lg p-4">
            <div class="text-xs text-slate-400 uppercase">Average score</div>
            <div class="text-2xl font-bold <?= scoreText($overall['score']) ?>">
                <?= $overall['score'] === null ? '–' : $overall['grade'] . ' · ' . $overall['score'] . '%' ?>
            </div>
        </div>
        <a href="<?= h(qs(['low' => $lowOnly ? '' : '1'])) ?>"
           class="rounded-lg p-4 border <?= $overall['low'] > 0 ? 'bg-red-950/50 border-red-800 hover:bg-red-950/80' : 'bg-slate-800/40 border-slate-800' ?> <?= $lowOnly ? 'ring-2 ring-red-500' : '' ?>">
            <div class="text-xs <?= $overall['low'] > 0 ? 'text-red-300' : 'text-slate-400' ?> uppercase">Below <?= LOW_SCORE_THRESHOLD ?>%</div>
            <div class="text-2xl font-bold <?= $overall['low'] > 0 ? 'text-red-400' : 'text-emerald-400' ?>"><?= $overall['low'] ?></div>
            <?php if ($overall['low'] > 0): ?><div class="text-xs text-red-300/80"><?= $lowOnly ? 'Showing only these · clear' : 'Click to show only these' ?></div><?php endif; ?>
        </a>
        <div class="rounded-lg p-4 border <?= ($changedCount + $listedCount) > 0 ? 'bg-amber-950/40 border-amber-800' : 'bg-slate-800/40 border-slate-800' ?>">
            <div class="text-xs text-slate-400 uppercase">Changed · Blocklisted</div>
            <div class="text-2xl font-bold <?= ($changedCount + $listedCount) > 0 ? 'text-amber-400' : 'text-emerald-400' ?>"><?= $changedCount ?> · <?= $listedCount ?></div>
        </div>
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
                    <?= h($alert['domain']) ?>
                </a>
                <span class="text-xs text-slate-400"><?= $alert['created_at'] ?> UTC</span>
            </div>
            <pre class="text-xs text-red-300 bg-black/40 p-3 rounded overflow-x-auto whitespace-pre-wrap"><?= h($alert['diff_summary']) ?></pre>
            <form method="POST" class="mt-3">
                <input type="hidden" name="action" value="approve_baseline">
                <input type="hidden" name="id" value="<?= $alert['domain_id'] ?>">
                <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
                <button class="bg-red-700 hover:bg-red-600 text-white text-xs px-3 py-1.5 rounded font-medium">
                    Acknowledge & Set as New Baseline
                </button>
            </form>
        </div>
        <?php endforeach; ?>
    </div>
    <?php endif; ?>

    <!-- Group scores -->
    <?php if (!empty($groupRows)): ?>
    <div class="space-y-3">
        <div class="flex items-center justify-between">
            <h2 class="text-sm font-semibold text-slate-300 uppercase tracking-wider">Groups</h2>
            <?php if ($filter !== 'all'): ?>
                <a href="<?= h(qs(['group' => 'all'])) ?>" class="text-xs text-blue-400 hover:underline">Show all groups</a>
            <?php endif; ?>
        </div>
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            <?php
            // Worst groups first so problems stand out
            usort($groupRows, fn($a, $b) => ($a['score'] ?? 101) <=> ($b['score'] ?? 101));
            foreach ($groupRows as $g):
                $active = $filter === $g['key'];
            ?>
            <a href="<?= h(qs(['group' => $g['key']])) ?>"
               class="block rounded-lg p-4 border transition hover:bg-slate-800/70
                      <?= $g['low'] > 0 ? 'border-red-800/80 bg-red-950/20' : 'border-slate-800 bg-slate-800/40' ?>
                      <?= $active ? 'ring-2 ring-blue-500' : '' ?>">
                <div class="flex items-start justify-between gap-3">
                    <div class="min-w-0">
                        <div class="font-semibold text-white truncate"><?= h($g['name']) ?></div>
                        <div class="text-xs text-slate-400">
                            <?= $g['count'] ?> domain<?= $g['count'] === 1 ? '' : 's' ?>
                            <?php if ($g['low'] > 0): ?>
                                · <span class="text-red-400 font-semibold"><?= $g['low'] ?> below <?= LOW_SCORE_THRESHOLD ?>%</span>
                            <?php endif; ?>
                        </div>
                    </div>
                    <div class="text-right shrink-0">
                        <div class="text-2xl font-extrabold leading-none <?= scoreText($g['score']) ?>"><?= h($g['grade']) ?></div>
                        <div class="text-xs text-slate-300"><?= $g['score'] === null ? 'n/a' : $g['score'] . '%' ?></div>
                    </div>
                </div>
                <div class="w-full bg-slate-800 h-1.5 rounded-full overflow-hidden mt-3">
                    <div class="h-full <?= scoreBar($g['score']) ?>" style="width: <?= (int)($g['score'] ?? 0) ?>%"></div>
                </div>
                <?php if ($g['worst'] && $g['count'] > 1): ?>
                <div class="text-xs text-slate-500 mt-2 truncate">
                    Lowest: <span class="<?= scoreText($g['worst']['score']) ?>"><?= h($g['worst']['domain']) ?> (<?= $g['worst']['score'] ?>%)</span>
                </div>
                <?php endif; ?>
            </a>
            <?php endforeach; ?>
        </div>
    </div>
    <?php endif; ?>

    <form method="POST" class="bg-slate-800/50 border border-slate-800 p-4 rounded-lg flex flex-wrap gap-3 items-end">
        <input type="hidden" name="action" value="add">
        <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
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
        <div class="w-48">
            <label class="block text-xs text-slate-400 mb-1">Group</label>
            <select name="group_id" class="w-full bg-slate-900 border border-slate-700 rounded px-3 py-2 text-sm text-white focus:outline-none focus:border-blue-500">
                <option value="">No group</option>
                <?php foreach ($groups as $g): ?>
                    <option value="<?= $g['id'] ?>" <?= (string)$filter === (string)$g['id'] ? 'selected' : '' ?>><?= h($g['name']) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <button class="bg-blue-600 hover:bg-blue-500 text-white px-5 py-2 rounded text-sm font-medium transition">
            + Add & Baseline
        </button>
    </form>

    <details class="bg-slate-800/30 border border-slate-800 rounded-lg p-4" <?= empty($groups) ? 'open' : '' ?>>
        <summary class="cursor-pointer text-sm font-medium text-slate-300 hover:text-white">Manage groups</summary>
        <div class="mt-4 space-y-3">
            <form method="POST" class="flex gap-2">
                <input type="hidden" name="action" value="add_group">
                <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
                <input type="text" name="name" placeholder="New group, e.g. Personal or Client sites" required
                       class="flex-1 bg-slate-900 border border-slate-700 rounded px-3 py-2 text-sm text-white focus:outline-none focus:border-blue-500">
                <button class="bg-blue-600 hover:bg-blue-500 text-white px-4 py-2 rounded text-sm font-medium">Add group</button>
            </form>
            <?php foreach ($groups as $g): ?>
            <div class="flex gap-2 items-center">
                <form method="POST" class="flex gap-2 flex-1">
                    <input type="hidden" name="action" value="rename_group">
                    <input type="hidden" name="group_id" value="<?= $g['id'] ?>">
                    <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
                    <input type="text" name="name" value="<?= h($g['name']) ?>" required
                           class="flex-1 bg-slate-900 border border-slate-700 rounded px-3 py-1.5 text-sm text-white focus:outline-none focus:border-blue-500">
                    <button class="text-xs bg-slate-800 hover:bg-slate-700 px-3 py-1.5 rounded">Rename</button>
                </form>
                <form method="POST" onsubmit="return confirm('Delete this group? Its domains become ungrouped.');">
                    <input type="hidden" name="action" value="delete_group">
                    <input type="hidden" name="group_id" value="<?= $g['id'] ?>">
                    <input type="hidden" name="return_to" value="/">
                    <button class="text-xs text-slate-500 hover:text-red-400 px-2 py-1.5">Delete</button>
                </form>
            </div>
            <?php endforeach; ?>
        </div>
    </details>

    <div class="space-y-2">
        <div class="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
            <div>
                Showing <?= count($domains) ?> of <?= count($all) ?>
                <?php if ($filter === 'none'): ?> · <span class="text-white">Ungrouped</span>
                <?php elseif ($filter !== 'all' && isset($groupNames[(int)$filter])): ?> · <span class="text-white"><?= h($groupNames[(int)$filter]) ?></span>
                <?php endif; ?>
                <?php if ($lowOnly): ?> · <span class="text-red-400">below <?= LOW_SCORE_THRESHOLD ?>% only</span> <a class="text-blue-400 hover:underline" href="<?= h(qs(['low' => ''])) ?>">clear</a><?php endif; ?>
            </div>
            <div class="flex gap-1">
                Sort:
                <a href="<?= h(qs(['sort' => 'score'])) ?>" class="<?= $sort === 'score' ? 'text-white font-semibold' : 'text-blue-400 hover:underline' ?>">lowest score</a> ·
                <a href="<?= h(qs(['sort' => 'name'])) ?>" class="<?= $sort === 'name' ? 'text-white font-semibold' : 'text-blue-400 hover:underline' ?>">name</a>
            </div>
        </div>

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
                    $latest = $d['latest'];
                    $audit = $d['audit'];
                    $score = $d['score'];
                    $sslExpiry = $latest['ssl']['valid_to'] ?? ($latest['ssl']['error'] ?? 'N/A');
                    $daysLeft = $latest['ssl']['days_left'] ?? null;
                    $isLow = $score !== null && $score < LOW_SCORE_THRESHOLD;
                    $rowAccent = match (true) {
                        $isLow || !empty($d['listed']) => 'border-l-4 border-l-red-500 bg-red-950/25',
                        $score !== null && $score < 80 => 'border-l-4 border-l-amber-500',
                        default => 'border-l-4 border-l-transparent',
                    };
                ?>
                <tr class="hover:bg-slate-800/30 <?= $rowAccent ?>">
                    <td class="p-4 font-medium text-white">
                        <a href="/domain.php?id=<?= $d['id'] ?>" class="text-blue-400 hover:text-blue-300 hover:underline font-semibold">
                            <?= h($d['domain']) ?>
                        </a>
                        <span class="block text-xs text-slate-500">DKIM: <?= h($d['dkim_selector']) ?></span>
                        <form method="POST" class="mt-1">
                            <input type="hidden" name="action" value="set_group">
                            <input type="hidden" name="id" value="<?= $d['id'] ?>">
                            <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
                            <select name="group_id" onchange="this.form.submit()"
                                    class="bg-transparent border border-slate-700/70 rounded text-xs text-slate-400 px-1.5 py-0.5 focus:outline-none">
                                <option value="">No group</option>
                                <?php foreach ($groups as $g): ?>
                                    <option value="<?= $g['id'] ?>" <?= (int)$d['group_id'] === (int)$g['id'] ? 'selected' : '' ?>><?= h($g['name']) ?></option>
                                <?php endforeach; ?>
                            </select>
                        </form>
                    </td>
                    <td class="p-4">
                        <?php if ($audit): ?>
                        <a href="/domain.php?id=<?= $d['id'] ?>" class="inline-flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 border <?= $isLow ? 'border-red-700' : 'border-slate-700' ?> px-2.5 py-1 rounded text-xs font-bold">
                            <span class="<?= scoreText($score) ?>"><?= $audit['grade'] ?></span>
                            <span class="text-slate-300"><?= $score ?>%</span>
                        </a>
                        <?php if (!empty($d['listed'])): ?>
                            <span class="block mt-1 text-xs font-semibold text-red-400">⛔ Blocklisted</span>
                        <?php endif; ?>
                        <?php if (!empty($d['fails'])): ?>
                            <span class="block mt-1 text-xs text-red-300/80" title="<?= h(implode(', ', array_column($d['fails'], 'name'))) ?>">
                                <?= count($d['fails']) ?> failing: <?= h(implode(', ', array_slice(array_column($d['fails'], 'name'), 0, 2))) ?><?= count($d['fails']) > 2 ? '…' : '' ?>
                            </span>
                        <?php endif; ?>
                        <?php else: ?>
                            <span class="text-xs text-slate-500">Not checked</span>
                        <?php endif; ?>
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
                        <?= h($sslExpiry) ?>
                        <?php if ($daysLeft !== null): ?>
                            <span class="block text-slate-500">(<?= $daysLeft ?> days)</span>
                        <?php endif; ?>
                    </td>
                    <td class="p-4 text-slate-400 text-xs"><?= $d['last_checked'] ?? 'Never' ?></td>
                    <td class="p-4 text-right space-x-2 whitespace-nowrap">
                        <a href="/domain.php?id=<?= $d['id'] ?>" class="text-xs bg-slate-800 hover:bg-slate-700 px-2.5 py-1.5 rounded inline-block">Report</a>
                        <form method="POST" class="inline">
                            <input type="hidden" name="action" value="check">
                            <input type="hidden" name="id" value="<?= $d['id'] ?>">
                            <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
                            <button class="text-xs bg-blue-900/60 hover:bg-blue-800 text-blue-200 px-2.5 py-1.5 rounded">Check</button>
                        </form>
                        <form method="POST" class="inline" onsubmit="return confirm('Remove this domain?');">
                            <input type="hidden" name="action" value="delete">
                            <input type="hidden" name="id" value="<?= $d['id'] ?>">
                            <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
                            <button class="text-xs text-slate-500 hover:text-red-400 px-1.5 py-1.5">✕</button>
                        </form>
                    </td>
                </tr>
                <?php endforeach; ?>

                <?php if (empty($all)): ?>
                <tr><td colspan="6" class="p-8 text-center text-slate-500">No domains added yet. Add one above to establish your first baseline.</td></tr>
                <?php elseif (empty($domains)): ?>
                <tr><td colspan="6" class="p-8 text-center text-slate-500">No domains match this filter.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
    </div>
</div>
</body>
</html>
