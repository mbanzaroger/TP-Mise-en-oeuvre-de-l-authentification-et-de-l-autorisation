<?php
// =====================================================================
//  Noyau de l'application : connexion BDD, session, authentification,
//  moteur de décision RBAC, protection CSRF et mise en page.
// =====================================================================
declare(strict_types=1);

const DB_HOST = '127.0.0.1';
const DB_NAME = 'rbac_tp';
const DB_USER = 'rbac';
const DB_PASS = 'rbac_pass';

const ACTIONS = ['lire', 'ecrire', 'supprimer', 'administrer'];
const ADMIN_RESOURCE = 1; // "Console d'administration"

// ------------------------------------------------------------ HTTPS
// Vrai si la requête arrive en HTTPS (directement, ou via un proxy comme Codespaces)
function is_https(): bool {
    return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https';
}

// Chemin de base de l'application ("" à la racine, "/rbac-tp/public" sous XAMPP),
// pour que les liens fonctionnent aussi depuis les sous-dossiers oidc/, api/, client/
define('BASE', PHP_SAPI === 'cli' ? '' :
    preg_replace('#/(oidc|api|client)$#', '', rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'])), '/')));
function url(string $path): string { return BASE . '/' . ltrim($path, '/'); }

// API_MODE : points d'accès machine (OAuth2, API) sans session ni CSRF.
// L'authentification s'y fait par jeton (Bearer) ou par secret client.
if (PHP_SAPI !== 'cli') {   // pas de session ni d'en-têtes pour les scripts en ligne de commande
    // FORCE_HTTPS=1 : toute requête HTTP est redirigée vers HTTPS (utile sous XAMPP)
    if (getenv('FORCE_HTTPS') === '1' && !is_https()) {
        header('Location: https://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'], true, 301);
        exit;
    }

    // En-têtes de sécurité
    header('X-Content-Type-Options: nosniff');            // pas de devinette du type de fichier
    header('X-Frame-Options: DENY');                      // pas d'affichage dans une iframe (clickjacking)
    header('Referrer-Policy: same-origin');
    header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; "
         . "style-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'");
    // HSTS : le navigateur n'utilisera plus que HTTPS pour ce site pendant 1 an
    // (sous Docker, c'est Apache qui l'envoie : HSTS_BY_SERVER=1)
    if (is_https() && getenv('HSTS_BY_SERVER') !== '1') header('Strict-Transport-Security: max-age=31536000');

    // Cookie de session : jamais lisible en JavaScript, jamais envoyé par un autre site,
    // et en HTTPS jamais envoyé en clair (Secure). Le préfixe __Host- interdit qu'un
    // sous-domaine le remplace.
    $https = is_https();
    session_name($https ? '__Host-RBACSESSID' : 'RBACSESSID');
    session_set_cookie_params(['path' => '/', 'secure' => $https, 'httponly' => true, 'samesite' => 'Strict']);
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    if (!defined('API_MODE')) session_start();
}

function db(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        $host = getenv('DB_HOST') ?: DB_HOST;
        $pdo = new PDO("mysql:host=$host;dbname=" . DB_NAME . ";charset=utf8mb4",
            getenv('DB_USER') ?: DB_USER, getenv('DB_PASS') ?: DB_PASS, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
    }
    return $pdo;
}

function q(string $sql, array $p = []): PDOStatement {
    $st = db()->prepare($sql);   // requêtes préparées : pas d'injection SQL
    $st->execute($p);
    return $st;
}

function e(?string $s): string { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }

// ---------------------------------------------------------------- Auth
function current_user(): ?array {
    if (empty($_SESSION['uid'])) return null;
    $u = q('SELECT * FROM users WHERE id = ?', [$_SESSION['uid']])->fetch();
    if (!$u || !$u['active']) { session_destroy(); return null; } // compte désactivé = déconnecté
    return $u;
}

function require_login(): array {
    $u = current_user();
    if (!$u) {
        // revenir à la page demandée après connexion (ex. écran d'autorisation OAuth2)
        $_SESSION['after_login'] = $_SERVER['REQUEST_URI'];
        header('Location: ' . url('login.php')); exit;
    }
    // Mot de passe réinitialisé par un admin : changement obligatoire avant toute autre page
    if (!empty($u['must_change_password'])
        && !in_array(basename($_SERVER['SCRIPT_NAME']), ['change_password.php', 'logout.php'], true)) {
        header('Location: ' . url('change_password.php')); exit;
    }
    return $u;
}

// Politique de mot de passe : renvoie un message d'erreur, ou null si le mot de passe est valide
function password_error(string $p): ?string {
    if (strlen($p) < 8) return 'Le mot de passe doit faire au moins 8 caractères.';
    if (!preg_match('/[a-z]/', $p) || !preg_match('/[A-Z]/', $p) || !preg_match('/\d/', $p))
        return 'Le mot de passe doit contenir une minuscule, une majuscule et un chiffre.';
    return null;
}

// Mot de passe temporaire aléatoire (sans caractères ambigus comme 0/O ou 1/l)
function temp_password(): string {
    $sets = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789'];
    $all = implode('', $sets);
    $p = '';
    foreach ($sets as $set) $p .= $set[random_int(0, strlen($set) - 1)];
    while (strlen($p) < 12) $p .= $all[random_int(0, strlen($all) - 1)];
    return str_shuffle($p);
}

// Réinitialisation par l'administrateur (utilisée par la page web et le script CLI)
function reset_password(int $userId, string $newPassword, bool $mustChange = true): void {
    q('UPDATE users SET password_hash = ?, must_change_password = ? WHERE id = ?',
        [password_hash($newPassword, PASSWORD_DEFAULT), (int)$mustChange, $userId]);
}

// --------------------------------------------------- Moteur de décision
// Refus par défaut. Ordre des règles :
//  1. compte inactif  -> refus
//  2. ressource verrouillée sans "administrer" -> refus
//  3. un des rôles accorde l'action -> autorisé
//  4. sinon -> refus
function decide(int $userId, int $resourceId, string $action): array {
    $u = q('SELECT * FROM users WHERE id = ?', [$userId])->fetch();
    $r = q('SELECT * FROM resources WHERE id = ?', [$resourceId])->fetch();
    if (!$u || !$r || !in_array($action, ACTIONS, true))
        return [false, 'Demande invalide.'];
    if (!$u['active'])
        return [false, "Le compte « {$u['login']} » est désactivé."];

    $grant = fn(string $a) => q(
        'SELECT ro.name FROM user_roles ur
           JOIN roles ro ON ro.id = ur.role_id
           JOIN permissions p ON p.role_id = ur.role_id
          WHERE ur.user_id = ? AND p.resource_id = ? AND p.action = ?',
        [$userId, $resourceId, $a])->fetchAll(PDO::FETCH_COLUMN);

    if ($r['locked'] && !$grant('administrer'))
        return [false, "La ressource « {$r['name']} » est verrouillée (réservée aux rôles « administrer »)."];

    $via = $grant($action);
    if ($via) return [true, 'Accordé par le rôle ' . implode(', ', $via) . '.'];

    $roles = q('SELECT ro.name FROM user_roles ur JOIN roles ro ON ro.id = ur.role_id WHERE ur.user_id = ?',
        [$userId])->fetchAll(PDO::FETCH_COLUMN);
    if (!$roles) return [false, "Aucun rôle attribué à « {$u['login']} »."];
    return [false, 'Aucun des rôles (' . implode(', ', $roles) . ") n'accorde « $action » sur « {$r['name']} »."];
}

function can(int $resourceId, string $action): bool {
    $u = current_user();
    return $u !== null && decide((int)$u['id'], $resourceId, $action)[0];
}

function audit(string $subject, string $action, string $resource, bool $ok, string $why): void {
    $actor = current_user()['login'] ?? 'anonyme';
    q('INSERT INTO audit_log (actor, subject, action, resource, allowed, reason) VALUES (?,?,?,?,?,?)',
        [$actor, $subject, $action, $resource, (int)$ok, $why]);
}

// Bloque la page si l'utilisateur n'a pas le droit (HTTP 403 + journal)
function require_perm(int $resourceId, string $action): array {
    $u = require_login();
    [$ok, $why] = decide((int)$u['id'], $resourceId, $action);
    if (!$ok) {
        $r = q('SELECT name FROM resources WHERE id = ?', [$resourceId])->fetchColumn() ?: '?';
        audit($u['login'], $action, (string)$r, false, $why);
        http_response_code(403);
        page_start('Accès refusé', $u);
        echo '<div class="verdict no"><b>403 · ACCÈS REFUSÉ</b><p>' . e($why) . '</p></div>';
        page_end(); exit;
    }
    return $u;
}

// ---------------------------------------------------------------- CSRF
function csrf(): string {
    $_SESSION['csrf'] ??= bin2hex(random_bytes(16));
    return '<input type="hidden" name="csrf" value="' . $_SESSION['csrf'] . '">';
}
function check_csrf(): void {
    if (PHP_SAPI !== 'cli' && !defined('API_MODE') && $_SERVER['REQUEST_METHOD'] === 'POST' &&
        !hash_equals($_SESSION['csrf'] ?? '', $_POST['csrf'] ?? '')) {
        http_response_code(400); exit('Jeton CSRF invalide.');
    }
}
check_csrf();

function flash(?string $msg = null, string $type = 'ok'): string {
    if ($msg !== null) { $_SESSION['flash'] = [$type, $msg]; return ''; }
    if (empty($_SESSION['flash'])) return '';
    [$t, $m] = $_SESSION['flash']; unset($_SESSION['flash']);
    return "<p class=\"flash $t\">" . e($m) . '</p>';
}
function redirect(string $to): never { header("Location: $to"); exit; }

// -------------------------------------------------------------- Layout
function page_start(string $title, ?array $u = null): void {
    $nav = '';
    if ($u) {
        $links = ['index.php' => 'Mon espace', 'client/index.php' => 'OAuth2 / OIDC', 'jwt.php' => 'Outil JWT'];
        if (can(ADMIN_RESOURCE, 'administrer')) $links += [
            'users.php' => '1 · Utilisateurs', 'roles.php' => '2 · Rôles',
            'resources.php' => '3 · Ressources', 'check.php' => '4 · Vérification',
            'audit.php' => 'Journal'];
        $cur = substr($_SERVER['SCRIPT_NAME'], strlen(BASE) + 1);
        foreach ($links as $href => $label)
            $nav .= '<a href="' . url($href) . '"' . ($cur === $href ? ' class="on"' : '') . '>' . e($label) . '</a>';
        $nav .= '<span class="me">' . e($u['login']) . ' · <a href="' . url('logout.php') . '">Déconnexion</a></span>';
    }
    echo '<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>' . e($title) . ' · RBAC</title><link rel="stylesheet" href="' . url('style.css') . '"></head><body>
<header><div class="wrap"><strong>Contrôle d\'accès RBAC</strong><nav>' . $nav . '</nav></div></header>
<main class="wrap"><h1>' . e($title) . '</h1>' . flash();
}
function page_end(): void {
    // libellés de colonnes pour l'affichage mobile des tableaux .stack
    echo '</main><script>for(const c of document.querySelectorAll(".stack td:not([data-l])")){const h=c.closest("table").rows[0].cells[c.cellIndex];c.dataset.l=h?h.textContent:""}</script></body></html>';
}
