<?php
require_once __DIR__ . '/engine.php';
session_start();
$flash = $_SESSION['flash'] ?? null;   // one-off result message from the previous action
unset($_SESSION['flash']);
session_write_close();                 // don't block other pages while checks run
$db = getDb();

function setFlash(array $flash): void
{
    session_start();
    $_SESSION['flash'] = $flash;
    session_write_close();
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';
    $groupIdOrNull = function ($v): ?int {
        $v = (int)($v ?? 0);
        return $v > 0 ? $v : null;
    };

    if ($action === 'add' && !empty($_POST['domain'])) {
        $domain = normaliseDomain($_POST['domain']);
        if ($domain === null) {
            setFlash(['invalid' => [trim($_POST['domain'])]]);
        } else {
            $dkim = trim($_POST['dkim_selector'] ?? '') ?: 'default';
            $stmt = $db->prepare("INSERT OR IGNORE INTO domains (domain, dkim_selector, group_id) VALUES (?, ?, ?)");
            $stmt->execute([$domain, $dkim, $groupIdOrNull($_POST['group_id'] ?? null)]);
            if ($stmt->rowCount() > 0) {
                setFlash(['added' => 1, 'start_checks' => true]);   // the browser then runs the first check
            } else {
                setFlash(['existing' => [$domain]]);
            }
        }
    } elseif ($action === 'bulk_add') {
        // Only saves the domains. The browser then checks them one at a time, so a long list can't time out.
        $list = parseDomainList((string)($_POST['domains'] ?? ''));
        $defaultDkim = trim($_POST['dkim_selector'] ?? '') ?: 'default';
        $groupId = $groupIdOrNull($_POST['group_id'] ?? null);
        $added = 0;
        $existing = [];
        $stmt = $db->prepare("INSERT OR IGNORE INTO domains (domain, dkim_selector, group_id) VALUES (?, ?, ?)");
        $db->beginTransaction();
        foreach ($list['domains'] as $domain => $dkim) {
            $stmt->execute([$domain, $dkim ?? $defaultDkim, $groupId]);
            if ($stmt->rowCount() > 0) {
                $added++;
            } else {
                $existing[] = $domain;
            }
        }
        $db->commit();
        setFlash(['added' => $added, 'existing' => $existing, 'invalid' => $list['invalid'], 'start_checks' => $added > 0]);
    } elseif ($action === 'check' && !empty($_POST['id'])) {
        runCheckForDomain($db, (int)$_POST['id']);
    } elseif ($action === 'check_all') {
        // Fallback for browsers without JavaScript; normally the page checks domains one request at a time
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
$unchecked = array_values(array_filter($all, fn($d) => $d['last_checked'] === null));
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
<div class="max-w-6xl mx-auto space-y-4">

    <!-- Header: title, summary pills, run all -->
    <div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div data-live="summary" class="flex flex-wrap items-center gap-2">
            <h1 class="text-xl font-bold text-white mr-2">Domain Watchdog</h1>
            <span class="text-xs bg-slate-800 border border-slate-700 rounded-full px-2.5 py-1 text-slate-300"><?= count($all) ?> domains</span>
            <span class="text-xs bg-slate-800 border border-slate-700 rounded-full px-2.5 py-1 text-slate-300">
                Avg <span class="font-bold <?= scoreText($overall['score']) ?>"><?= $overall['score'] === null ? '–' : $overall['grade'] . ' ' . $overall['score'] . '%' ?></span>
            </span>
            <a href="<?= h(qs(['low' => $lowOnly ? '' : '1'])) ?>" title="<?= $lowOnly ? 'Show all' : 'Show only these' ?>"
               class="text-xs rounded-full px-2.5 py-1 border <?= $overall['low'] > 0 ? 'bg-red-950/60 border-red-800 text-red-300 hover:bg-red-900/60' : 'bg-slate-800 border-slate-700 text-slate-400' ?> <?= $lowOnly ? 'ring-2 ring-red-500' : '' ?>">
                <span class="font-bold"><?= $overall['low'] ?></span> below <?= LOW_SCORE_THRESHOLD ?>%
            </a>
            <?php if ($changedCount > 0): ?>
                <span class="text-xs rounded-full px-2.5 py-1 border bg-amber-950/50 border-amber-800 text-amber-300"><span class="font-bold"><?= $changedCount ?></span> changed</span>
            <?php endif; ?>
            <?php if ($listedCount > 0): ?>
                <span class="text-xs rounded-full px-2.5 py-1 border bg-red-950/60 border-red-800 text-red-300"><span class="font-bold"><?= $listedCount ?></span> blocklisted</span>
            <?php endif; ?>
        </div>
        <form method="POST" id="run-all">
            <input type="hidden" name="action" value="check_all">
            <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
            <button class="bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white px-5 py-2 rounded-lg text-sm font-semibold shadow transition">
                ↻ Run All Checks
            </button>
        </form>
    </div>

    <!-- Add domain -->
    <form method="POST" class="flex flex-wrap gap-2">
        <input type="hidden" name="action" value="add">
        <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
        <input type="text" name="domain" placeholder="Add a domain, e.g. example.com" required
               class="flex-1 min-w-[200px] bg-slate-800/60 border border-slate-700 rounded px-3 py-2 text-sm text-white focus:outline-none focus:border-blue-500">
        <input type="text" name="dkim_selector" placeholder="DKIM selector (optional)"
               class="w-48 bg-slate-800/60 border border-slate-700 rounded px-3 py-2 text-sm text-white focus:outline-none focus:border-blue-500">
        <select name="group_id" class="w-40 bg-slate-800/60 border border-slate-700 rounded px-3 py-2 text-sm text-white focus:outline-none focus:border-blue-500">
            <option value="">No group</option>
            <?php foreach ($groups as $g): ?>
                <option value="<?= $g['id'] ?>" <?= (string)$filter === (string)$g['id'] ? 'selected' : '' ?>><?= h($g['name']) ?></option>
            <?php endforeach; ?>
        </select>
        <button class="bg-slate-700 hover:bg-slate-600 text-white px-4 py-2 rounded text-sm font-medium transition">+ Add</button>
    </form>

    <!-- Bulk add -->
    <details class="bg-slate-800/40 border border-slate-800 rounded-lg">
        <summary class="cursor-pointer px-3 py-2 text-sm text-slate-300 hover:text-white">Bulk add domains</summary>
        <form method="POST" class="px-3 pb-3 space-y-2">
            <input type="hidden" name="action" value="bulk_add">
            <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
            <textarea name="domains" rows="8" required spellcheck="false" autocapitalize="off" aria-label="Domains to add"
                      placeholder="example.com&#10;example.org, google&#10;https://www.example.net/"
                      class="w-full bg-slate-800/60 border border-slate-700 rounded px-3 py-2 text-sm font-mono text-white focus:outline-none focus:border-blue-500"></textarea>
            <p class="text-xs text-slate-400">One per line, or separated by commas. To set a DKIM selector for one domain, put it after the domain on the same line.</p>
            <div class="flex flex-wrap gap-2">
                <input type="text" name="dkim_selector" placeholder="DKIM selector for the rest (optional)" aria-label="DKIM selector for the rest"
                       class="flex-1 min-w-[200px] bg-slate-800/60 border border-slate-700 rounded px-3 py-2 text-sm text-white focus:outline-none focus:border-blue-500">
                <select name="group_id" aria-label="Group" class="w-40 bg-slate-800/60 border border-slate-700 rounded px-3 py-2 text-sm text-white focus:outline-none focus:border-blue-500">
                    <option value="">No group</option>
                    <?php foreach ($groups as $g): ?>
                        <option value="<?= $g['id'] ?>" <?= (string)$filter === (string)$g['id'] ? 'selected' : '' ?>><?= h($g['name']) ?></option>
                    <?php endforeach; ?>
                </select>
                <button class="bg-slate-700 hover:bg-slate-600 text-white px-4 py-2 rounded text-sm font-medium transition">+ Add all</button>
            </div>
        </form>
    </details>

    <?php if ($flash): ?>
    <div class="bg-slate-800/60 border border-slate-700 rounded-lg px-3 py-2 text-sm space-y-1 break-words" role="status">
        <?php if (isset($flash['added'])): ?>
            <p class="text-slate-200"><?= $flash['added'] ?> domain<?= $flash['added'] === 1 ? '' : 's' ?> added.</p>
        <?php endif; ?>
        <?php if (!empty($flash['existing'])): ?>
            <p class="text-slate-400">Already on the list, left unchanged: <?= h(implode(', ', $flash['existing'])) ?></p>
        <?php endif; ?>
        <?php if (!empty($flash['invalid'])): ?>
            <p class="text-amber-300">Not a valid domain, skipped: <?= h(implode(', ', $flash['invalid'])) ?></p>
        <?php endif; ?>
    </div>
    <?php endif; ?>

    <?php if (!empty($all)):
        $forRunner = fn(array $list) => h(json_encode(array_map(fn($d) => ['id' => $d['id'], 'domain' => $d['domain']], $list)));
    ?>
    <!-- Progress of checks started from this page; also offers a first check for new domains -->
    <div id="checks" data-start="<?= !empty($flash['start_checks']) ? '1' : '' ?>"
         data-all="<?= $forRunner($all) ?>" data-unchecked="<?= $forRunner($unchecked) ?>" <?= empty($unchecked) ? 'hidden' : '' ?>
         class="flex flex-wrap items-center gap-3 bg-blue-950/40 border border-blue-900 rounded-lg px-3 py-2 text-sm text-blue-200">
        <span id="checks-text" class="flex-1 min-w-0 break-words" role="status"><?= count($unchecked) ?> domain<?= count($unchecked) === 1 ? '' : 's' ?> waiting for a first check.</span>
        <button type="button" id="checks-first" class="bg-blue-600 hover:bg-blue-500 text-white text-xs px-3 py-1.5 rounded font-medium">Check now</button>
        <div id="checks-bar" role="progressbar" aria-label="Domain checks" aria-valuemin="0" hidden
             class="basis-full h-2 bg-slate-800 rounded-full overflow-hidden">
            <div class="h-full w-0 bg-blue-500 rounded-full transition-all duration-500"></div>
        </div>
    </div>
    <?php endif; ?>

    <!-- Group pills + new group form -->
    <div class="flex flex-wrap items-center gap-2">
        <a href="<?= h(qs(['group' => 'all'])) ?>"
           class="text-xs rounded-full px-3 py-1 border <?= $filter === 'all' ? 'bg-blue-600 border-blue-500 text-white' : 'bg-slate-800 border-slate-700 text-slate-300 hover:bg-slate-700' ?>">All</a>
        <div data-live="groups" class="contents">
        <?php
        // Worst groups first so problems stand out
        usort($groupRows, fn($a, $b) => ($a['score'] ?? 101) <=> ($b['score'] ?? 101));
        foreach ($groupRows as $g):
            $active = $filter === $g['key'];
            $tip = $g['count'] . ' domain' . ($g['count'] === 1 ? '' : 's')
                . ($g['worst'] ? ' · lowest: ' . $g['worst']['domain'] . ' (' . $g['worst']['score'] . '%)' : '');
        ?>
        <a href="<?= h(qs(['group' => $g['key']])) ?>" title="<?= h($tip) ?>"
           class="inline-flex items-center gap-1.5 text-xs rounded-full pl-3 pr-1 py-0.5 border transition
                  <?= $active ? 'ring-2 ring-blue-500' : '' ?>
                  <?= $g['low'] > 0 ? 'bg-red-950/40 border-red-800/80 hover:bg-red-950/70' : 'bg-slate-800 border-slate-700 hover:bg-slate-700' ?>">
            <span class="text-slate-200"><?= h($g['name']) ?></span>
            <?php if ($g['low'] > 0): ?>
                <span class="text-red-400 font-semibold"><?= $g['low'] ?> low</span>
            <?php endif; ?>
            <span class="rounded-full px-2 py-0.5 bg-slate-900/80 font-bold <?= scoreText($g['score']) ?>">
                <?= h($g['grade']) ?><?= $g['score'] === null ? '' : ' ' . $g['score'] . '%' ?>
            </span>
        </a>
        <?php endforeach; ?>
        </div>

        <form method="POST" class="inline-flex gap-1">
            <input type="hidden" name="action" value="add_group">
            <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
            <input type="text" name="name" placeholder="New group" required
                   class="w-32 bg-slate-800/60 border border-slate-700 rounded-full px-3 py-1 text-xs text-white focus:outline-none focus:border-blue-500">
            <button class="text-xs bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-full px-2.5 py-1">+</button>
        </form>

        <?php if (!empty($groups)): ?>
        <details class="relative">
            <summary class="list-none cursor-pointer text-xs text-slate-500 hover:text-slate-300 px-1 py-1">Edit groups</summary>
            <div class="absolute z-10 mt-2 w-80 bg-slate-800 border border-slate-700 rounded-lg p-3 shadow-xl space-y-2">
                <?php foreach ($groups as $g): ?>
                <div class="flex gap-1 items-center">
                    <form method="POST" class="flex gap-1 flex-1">
                        <input type="hidden" name="action" value="rename_group">
                        <input type="hidden" name="group_id" value="<?= $g['id'] ?>">
                        <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
                        <input type="text" name="name" value="<?= h($g['name']) ?>" required
                               class="flex-1 min-w-0 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-white focus:outline-none focus:border-blue-500">
                        <button class="text-xs bg-slate-700 hover:bg-slate-600 px-2 py-1 rounded">Rename</button>
                    </form>
                    <form method="POST" onsubmit="return confirm('Delete this group? Its domains become ungrouped.');">
                        <input type="hidden" name="action" value="delete_group">
                        <input type="hidden" name="group_id" value="<?= $g['id'] ?>">
                        <input type="hidden" name="return_to" value="/">
                        <button class="text-xs text-slate-500 hover:text-red-400 px-1.5 py-1" title="Delete group">✕</button>
                    </form>
                </div>
                <?php endforeach; ?>
            </div>
        </details>
        <?php endif; ?>
    </div>

    <div data-live="alerts" <?= empty($alerts) ? 'hidden' : '' ?> class="bg-red-950/50 border border-red-800 rounded-lg p-3 space-y-2">
        <h2 class="text-red-400 text-sm font-semibold">⚠️ Unacknowledged changes (<?= count($alerts) ?>)</h2>
        <?php foreach ($alerts as $alert):
            $changeCount = count(preg_split('/\n\n(?=\[)/', trim($alert['diff_summary'])));
        ?>
        <details class="bg-slate-900/80 border border-red-900/50 rounded">
            <summary class="cursor-pointer list-none flex flex-wrap items-center gap-3 px-3 py-2 text-sm">
                <span class="text-red-400">▸</span>
                <a href="/domain.php?id=<?= $alert['domain_id'] ?>" class="font-semibold text-white hover:underline"><?= h($alert['domain']) ?></a>
                <span class="text-xs text-red-300"><?= $changeCount ?> change<?= $changeCount === 1 ? '' : 's' ?></span>
                <span class="text-xs text-slate-500"><?= $alert['created_at'] ?> UTC</span>
                <form method="POST" class="ml-auto">
                    <input type="hidden" name="action" value="approve_baseline">
                    <input type="hidden" name="id" value="<?= $alert['domain_id'] ?>">
                    <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
                    <button class="bg-red-700 hover:bg-red-600 text-white text-xs px-3 py-1 rounded font-medium">Acknowledge &amp; set baseline</button>
                </form>
            </summary>
            <pre class="text-xs text-red-300 bg-black/40 mx-3 mb-3 p-3 rounded overflow-x-auto whitespace-pre-wrap max-h-80 overflow-y-auto"><?= h($alert['diff_summary']) ?></pre>
        </details>
        <?php endforeach; ?>
    </div>

    <div data-live="domains" class="space-y-2">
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
                <tr data-domain="<?= $d['id'] ?>" class="hover:bg-slate-800/30 <?= $rowAccent ?>">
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
                        <form method="POST" class="inline" data-check="<?= h($d['domain']) ?>">
                            <input type="hidden" name="action" value="check">
                            <input type="hidden" name="id" value="<?= $d['id'] ?>">
                            <input type="hidden" name="return_to" value="<?= h($returnTo) ?>">
                            <button class="text-xs bg-blue-900/60 hover:bg-blue-800 disabled:opacity-60 text-blue-200 px-2.5 py-1.5 rounded">Check</button>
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
<?php if (!empty($all)): ?>
<script>
(() => {
    const box = document.getElementById('checks');
    const text = document.getElementById('checks-text');
    const bar = document.getElementById('checks-bar');
    const firstButton = document.getElementById('checks-first');
    const runAll = document.getElementById('run-all');
    const runAllButton = runAll.querySelector('button');
    // Each check makes one rdap.org request, and rdap.org allows 10 every 10 seconds
    const MIN_GAP_MS = 1200;

    const queue = [];   // domains still to check, including the one being checked
    let done = 0, failed = [], running = false;

    const findRow = (root, id) => root.querySelector(`tr[data-domain="${id}"]`);

    function markRow(id, label) {
        const button = findRow(document, id)?.querySelector('[data-check] button');
        if (!button) return;
        button.disabled = true;
        button.textContent = label;
    }

    function showProgress() {
        const total = done + queue.length;
        const fill = bar.firstElementChild;
        bar.hidden = false;
        bar.setAttribute('aria-valuemax', total);
        // A single check has no steps to count, so its bar pulses instead of filling
        const single = total === 1 && queue.length > 0;
        if (single) bar.removeAttribute('aria-valuenow');
        else bar.setAttribute('aria-valuenow', done);
        fill.classList.toggle('animate-pulse', single);
        fill.style.width = single ? '100%' : `${done / total * 100}%`;
        if (queue.length === 0) return;
        text.textContent = single
            ? `Checking ${queue[0].domain}…`
            : `Checking ${done + 1} of ${total}: ${queue[0].domain}. Keep this page open.`;
    }

    // Runs one check. The answer redirects to this page, so it also brings the updated results.
    async function check(d) {
        try {
            const res = await fetch('/', {
                method: 'POST',
                body: new URLSearchParams({action: 'check', id: d.id, return_to: location.pathname + location.search}),
            });
            if (!res.ok || !res.redirected) return null;
            const page = new DOMParser().parseFromString(await res.text(), 'text/html');
            return page.querySelector('[data-live="domains"]') ? page : null;
        } catch {
            return null;
        }
    }

    function showResults(page) {
        for (const region of document.querySelectorAll('[data-live]')) {
            const fresh = page.querySelector(`[data-live="${region.dataset.live}"]`);
            if (!fresh) continue;
            // Don't close something being read if nothing in it changed
            if (region.querySelector('details[open]') && region.textContent === fresh.textContent) continue;
            region.replaceWith(fresh);
        }
        box.dataset.unchecked = page.getElementById('checks')?.dataset.unchecked ?? '[]';
    }

    // One request per domain, so a long list can't hit PHP's time limit
    async function run(domains) {
        for (const d of domains) {
            if (queue.some(q => q.id === d.id)) continue;
            queue.push(d);
            markRow(d.id, 'Queued');
        }
        if (queue.length === 0) return;
        if (running) {
            showProgress();
            return;
        }

        running = true;
        done = 0;
        failed = [];
        box.hidden = false;
        firstButton.hidden = true;
        runAllButton.disabled = true;
        let latest = null;
        while (queue.length > 0) {
            const d = queue[0];
            markRow(d.id, 'Checking…');
            showProgress();
            const gap = new Promise(resolve => setTimeout(resolve, MIN_GAP_MS));
            const page = await check(d);
            if (page) {
                latest = page;
                // Update the row in place; sorting and totals wait until the end so rows don't jump about
                const fresh = findRow(page, d.id);
                if (fresh) findRow(document, d.id)?.replaceWith(fresh.cloneNode(true));
            } else {
                failed.push(d.domain);
                markRow(d.id, 'Failed');
            }
            if (queue.length > 1) await gap;
            queue.shift();
            done++;
        }
        showProgress();
        if (latest) showResults(latest);
        for (const button of document.querySelectorAll('[data-check] button')) {
            button.disabled = false;
            button.textContent = 'Check';
        }
        running = false;
        runAllButton.disabled = false;
        firstButton.hidden = JSON.parse(box.dataset.unchecked).length === 0;
        text.textContent = failed.length > 0
            ? `Checks finished. Couldn't check: ${failed.join(', ')}.`
            : `Finished checking ${done} domain${done === 1 ? '' : 's'}.`;
    }

    firstButton.addEventListener('click', () => run(JSON.parse(box.dataset.unchecked)));
    document.addEventListener('submit', event => {
        const form = event.target;
        if (form === runAll) {
            event.preventDefault();
            run(JSON.parse(box.dataset.all));
        } else if (form.dataset.check) {
            event.preventDefault();
            run([{id: Number(form.elements.id.value), domain: form.dataset.check}]);
        }
    });
    // Leaving the page drops whatever is still queued
    window.addEventListener('beforeunload', event => {
        if (queue.length > 1) event.preventDefault();
    });
    if (box.dataset.start) run(JSON.parse(box.dataset.unchecked));
})();
</script>
<?php endif; ?>
</body>
</html>
