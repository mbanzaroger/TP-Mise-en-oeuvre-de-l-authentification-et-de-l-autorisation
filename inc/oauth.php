<?php
// =====================================================================
//  TP – JWT et OAuth2 / OpenID Connect
//  Bibliothèque JWT (RS256) et outils du serveur d'autorisation.
//  Écrite sans dépendance pour que chaque étape soit visible.
//  En production : utiliser une bibliothèque éprouvée (firebase/php-jwt,
//  web-token/jwt-framework) et un fournisseur d'identité (Keycloak, Entra ID…).
// =====================================================================
declare(strict_types=1);
require_once __DIR__ . '/bootstrap.php';

const ACCESS_TOKEN_TTL = 600;          // 10 min : un jeton d'accès vit peu de temps
const ID_TOKEN_TTL     = 600;
const CODE_TTL         = 60;           // code d'autorisation : 60 s, usage unique
const API_AUDIENCE     = 'rbac-api';   // "aud" attendu par l'API
const CLOCK_SKEW       = 30;           // tolérance d'horloge (s)

// Crée les tables OAuth2 si la base date d'avant ce TP (applique sql/migration_002_oauth.sql).
// Nécessite le droit CREATE (c'est le cas avec root sous Docker et Kubernetes).
function ensure_oauth_schema(): void {
    if (PHP_SAPI !== 'cli' && q("SHOW TABLES LIKE 'oauth_clients'")->fetch()) return;
    $sql = (string)file_get_contents(__DIR__ . '/../sql/migration_002_oauth.sql');
    $sql = preg_replace('/^\s*(USE|SET NAMES)\b[^;]*;/mi', '', $sql);   // la connexion est déjà sur la bonne base
    try {
        db()->exec($sql);
    } catch (PDOException $ex) {
        http_response_code(500);
        exit('Tables OAuth2 absentes et création impossible (' . e($ex->getMessage()) . ').<br>'
           . 'Appliquez la migration : <code>docker compose exec -T db mariadb -uroot -proot &lt; sql/migration_002_oauth.sql</code>');
    }
}
ensure_oauth_schema();

const SCOPES = [
    'openid'         => 'Vous identifier (OpenID Connect)',
    'profile'        => 'Voir votre nom',
    'email'          => 'Voir votre adresse e-mail',
    'roles'          => 'Voir vos rôles',
    'api.read'       => 'Lire vos ressources et vos droits via l\'API',
    'api.admin'      => 'Administrer les utilisateurs via l\'API (si vous êtes administrateur)',
    'paiement.write' => 'Envoyer des paiements (service à service)',
];

// Identifiant de l'émetteur ("iss"). Fixe, pour que les jetons restent valides
// quel que soit le nom d'hôte utilisé (localhost, Codespaces, Kubernetes).
function issuer(): string { return getenv('OIDC_ISSUER') ?: 'https://rbac-tp.local'; }

// URL publique de ce serveur, d'après la requête en cours
function public_base(): string {
    $host = $_SERVER['HTTP_X_FORWARDED_HOST'] ?? $_SERVER['HTTP_HOST'] ?? 'localhost';
    return 'https://' . $host . BASE;
}

// ------------------------------------------------------------ Base64URL
function b64u_enc(string $d): string { return rtrim(strtr(base64_encode($d), '+/', '-_'), '='); }
function b64u_dec(string $d): string|false {
    if (!preg_match('/^[A-Za-z0-9_-]*$/', $d)) return false;
    return base64_decode(strtr($d, '-_', '+/') . str_repeat('=', (4 - strlen($d) % 4) % 4), true);
}

// ------------------------------------------------------- Clés de signature
// Clé RSA 2048 générée au premier usage et conservée en base.
function signing_key(): array {
    $k = q('SELECT * FROM jwk_keys WHERE active = 1 ORDER BY created_at DESC LIMIT 1')->fetch();
    if ($k) return $k;
    $res = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    openssl_pkey_export($res, $priv);
    $pub = openssl_pkey_get_details($res)['key'];
    $kid = substr(hash('sha256', $pub), 0, 16);
    q('INSERT IGNORE INTO jwk_keys (kid, private_pem, public_pem) VALUES (?,?,?)', [$kid, $priv, $pub]);
    return q('SELECT * FROM jwk_keys WHERE kid = ?', [$kid])->fetch();
}

// Clé publique au format JWK (publiée dans /oidc/jwks.php)
function public_jwk(array $k): array {
    $d = openssl_pkey_get_details(openssl_pkey_get_public($k['public_pem']));
    return ['kty' => 'RSA', 'use' => 'sig', 'alg' => 'RS256', 'kid' => $k['kid'],
            'n' => b64u_enc($d['rsa']['n']), 'e' => b64u_enc($d['rsa']['e'])];
}

// ------------------------------------------------------------------ JWT
// Signe : base64url(en-tête) . base64url(charge utile) . base64url(signature RSA-SHA256)
function jwt_sign(array $claims): string {
    $k = signing_key();
    $head = b64u_enc(json_encode(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => $k['kid']]));
    $body = b64u_enc(json_encode($claims, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    openssl_sign("$head.$body", $sig, $k['private_pem'], OPENSSL_ALGO_SHA256);
    return "$head.$body." . b64u_enc($sig);
}

// Décode SANS vérifier (pour l'affichage pédagogique uniquement)
function jwt_parts(string $jwt): ?array {
    $p = explode('.', trim($jwt));
    if (count($p) !== 3) return null;
    $h = json_decode((string)b64u_dec($p[0]), true);
    $c = json_decode((string)b64u_dec($p[1]), true);
    return is_array($h) && is_array($c) ? ['header' => $h, 'claims' => $c, 'raw' => $p] : null;
}

// Vérifie un JWT. Renvoie [claims, null] ou [null, "raison du refus"].
// Chaque contrôle correspond à une attaque connue.
function jwt_verify(string $jwt, ?string $audience = null): array {
    $parts = jwt_parts($jwt);
    if (!$parts) return [null, 'jeton mal formé (3 parties base64url attendues)'];
    [$h, $c, [$h64, $c64, $s64]] = [$parts['header'], $parts['claims'], $parts['raw']];

    // 1. Algorithme imposé par le SERVEUR : refuse "none" et la confusion RS256/HS256
    if (($h['alg'] ?? '') !== 'RS256') return [null, 'algorithme refusé : « ' . ($h['alg'] ?? '?') . ' » (seul RS256 est accepté)'];
    // 2. Clé connue
    $k = q('SELECT * FROM jwk_keys WHERE kid = ?', [(string)($h['kid'] ?? '')])->fetch();
    if (!$k) return [null, 'clé de signature inconnue (kid)'];
    // 3. Signature : toute modification de l'en-tête ou de la charge utile la casse
    $sig = b64u_dec($s64);
    if ($sig === false || openssl_verify("$h64.$c64", $sig, $k['public_pem'], OPENSSL_ALGO_SHA256) !== 1)
        return [null, 'signature invalide : le jeton a été modifié ou signé par une autre clé'];
    // 4. Émetteur
    if (($c['iss'] ?? '') !== issuer()) return [null, 'émetteur (iss) inattendu'];
    // 5. Dates
    $now = time();
    if (!isset($c['exp']) || $now > (int)$c['exp'] + CLOCK_SKEW) return [null, 'jeton expiré (exp)'];
    if (isset($c['nbf']) && $now + CLOCK_SKEW < (int)$c['nbf']) return [null, 'jeton pas encore valide (nbf)'];
    // 6. Destinataire : un jeton émis pour un autre service ne doit pas être accepté
    if ($audience !== null && !in_array($audience, (array)($c['aud'] ?? []), true))
        return [null, 'audience (aud) incorrecte : jeton non destiné à « ' . $audience . ' »'];
    return [$c, null];
}

// ------------------------------------------------------------- Clients
function oauth_client(string $id): ?array {
    return q('SELECT * FROM oauth_clients WHERE client_id = ?', [$id])->fetch() ?: null;
}

// Authentifie le client : HTTP Basic (client_secret_basic) ou formulaire (client_secret_post)
function authenticate_client(): ?array {
    $id = $_SERVER['PHP_AUTH_USER'] ?? $_POST['client_id'] ?? '';
    $secret = $_SERVER['PHP_AUTH_PW'] ?? $_POST['client_secret'] ?? '';
    if ($id === '' && !empty($_SERVER['HTTP_AUTHORIZATION']) && str_starts_with($_SERVER['HTTP_AUTHORIZATION'], 'Basic '))
        [$id, $secret] = array_pad(explode(':', (string)base64_decode(substr($_SERVER['HTTP_AUTHORIZATION'], 6)), 2), 2, '');
    $c = oauth_client(urldecode((string)$id));
    return $c && password_verify(urldecode((string)$secret), $c['secret_hash']) ? $c : null;
}

function scope_list(string $s): array { return array_values(array_unique(array_filter(explode(' ', trim($s))))); }

// ---------------------------------------------------------- Réponses JSON
function json_out(int $status, array $data, array $headers = []): never {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    foreach ($headers as $h) header($h);
    http_response_code($status);   // après les en-têtes : PHP force 401 dès qu'il voit WWW-Authenticate
    echo json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), "\n";
    exit;
}

function oauth_error(int $status, string $error, string $desc): never {
    json_out($status, ['error' => $error, 'error_description' => $desc]);
}

// ------------------------------------------------------------- API (Bearer)
// Exige un jeton d'accès valide pour l'API et les scopes demandés.
// 401 = pas authentifié (jeton absent ou invalide) ; 403 = scope insuffisant.
function require_bearer(array $scopes = []): array {
    $auth = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
    if (!preg_match('/^Bearer\s+(\S+)$/i', $auth, $m))
        json_out(401, ['error' => 'invalid_request', 'error_description' => 'jeton d\'accès manquant (en-tête Authorization: Bearer …)'],
            ['WWW-Authenticate: Bearer realm="rbac-api"']);
    [$c, $err] = jwt_verify($m[1], API_AUDIENCE);
    if (!$c) {
        audit('api', 'api', 'API', false, 'Jeton refusé : ' . $err);
        json_out(401, ['error' => 'invalid_token', 'error_description' => $err],
            ['WWW-Authenticate: Bearer realm="rbac-api", error="invalid_token", error_description="' . addslashes($err) . '"']);
    }
    $missing = array_diff($scopes, scope_list($c['scope'] ?? ''));
    if ($missing)
        json_out(403, ['error' => 'insufficient_scope', 'error_description' => 'scope manquant : ' . implode(' ', $missing)],
            ['WWW-Authenticate: Bearer realm="rbac-api", error="insufficient_scope", scope="' . implode(' ', $scopes) . '"']);
    return $c;
}

// Rôles d'un utilisateur (pour la revendication "roles")
function user_roles(int $uid): array {
    return q('SELECT ro.name FROM user_roles ur JOIN roles ro ON ro.id = ur.role_id WHERE ur.user_id = ? ORDER BY ro.name',
        [$uid])->fetchAll(PDO::FETCH_COLUMN);
}

// --------------------------------------------- Outils de l'application cliente
// Appel HTTP interne (serveur à serveur) vers le serveur d'autorisation / l'API.
// OIDC_INTERNAL_URL : adresse vue depuis le serveur (défaut : http://127.0.0.1)
function internal_call(string $method, string $path, array $headers = [], ?array $form = null): array {
    $url = rtrim(getenv('OIDC_INTERNAL_URL') ?: 'http://127.0.0.1', '/') . BASE . $path;
    $headers[] = 'X-Forwarded-Proto: https';                 // derrière le proxy TLS
    $headers[] = 'X-Forwarded-Host: ' . ($_SERVER['HTTP_HOST'] ?? 'localhost');
    $opts = ['method' => $method, 'ignore_errors' => true, 'timeout' => 5, 'header' => ''];
    if ($form !== null) {
        $headers[] = 'Content-Type: application/x-www-form-urlencoded';
        $opts['content'] = http_build_query($form);
    }
    $opts['header'] = implode("\r\n", $headers);
    $body = @file_get_contents($url, false, stream_context_create(['http' => $opts]));
    $status = isset($http_response_header[0]) && preg_match('#\s(\d{3})\s#', $http_response_header[0], $m) ? (int)$m[1] : 0;
    return [$status, $body === false ? null : (json_decode($body, true) ?? $body)];
}

function pretty(mixed $v): string {
    return e(is_string($v) ? $v : json_encode($v, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
}

// Affiche un JWT : ses 3 parties en couleur, l'en-tête et la charge utile décodés, et le verdict
function jwt_card(string $title, string $jwt, ?string $aud): string {
    $p = jwt_parts($jwt);
    [$ok, $err] = jwt_verify($jwt, $aud);
    $raw = explode('.', $jwt);
    $h = '<div class="card"><h2>' . e($title) . '</h2>';
    $h .= '<p class="jwt"><span class="j1">' . e($raw[0] ?? '') . '</span>.<span class="j2">' . e($raw[1] ?? '')
        . '</span>.<span class="j3">' . e($raw[2] ?? '') . '</span></p>';
    $h .= $ok ? '<p class="flash">✓ Signature RS256 vérifiée · émetteur, dates et audience « ' . e((string)$aud) . ' » valides</p>'
              : '<p class="flash no">✗ Refusé : ' . e($err) . '</p>';
    if ($p) {
        $c = $p['claims'];
        foreach (['exp', 'iat', 'nbf', 'auth_time'] as $t)
            if (isset($c[$t]) && is_int($c[$t])) $c[$t] = $c[$t] . '  (' . date('d/m/Y H:i:s', $c[$t]) . ' UTC)';
        $h .= '<div class="grid2"><div><h3>En-tête</h3><pre>' . pretty($p['header']) . '</pre></div>'
            . '<div><h3>Charge utile (revendications)</h3><pre>' . pretty($c) . '</pre></div></div>';
    }
    return $h . '</div>';
}
