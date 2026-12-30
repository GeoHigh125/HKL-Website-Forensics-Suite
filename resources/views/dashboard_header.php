<?php
/** Shared navigation and application title; choose active platform in the caller. */
$dashboardTitle = htmlspecialchars((string) ($config['name'] ?? 'HKL Website Forensics Suite'), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$dashboardVersion = htmlspecialchars((string) ($config['version'] ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
?>
<header class="app-header">
    <div class="app-shell">
        <h1><?= $dashboardTitle ?></h1>
        <p>Alleen-lezen forensische analyse<?php if ($dashboardVersion !== ''): ?> <span class="app-version">· Versie <?= $dashboardVersion ?></span><?php endif; ?></p>
    </div>
</header>
<nav class="platform-nav" aria-label="Platformkeuze">
    <a href="/"<?= $dashboardPlatform === 'MediaWiki' ? ' aria-current="page"' : '' ?>>MediaWiki</a>
    <a href="/tng.php"<?= $dashboardPlatform === 'TNG' ? ' aria-current="page"' : '' ?>>TNG</a>
</nav>
