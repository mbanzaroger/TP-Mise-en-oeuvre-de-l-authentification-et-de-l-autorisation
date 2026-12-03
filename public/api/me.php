<?php
// GET /api/me.php : qui suis-je ? (tout jeton d'accès valide)
define('API_MODE', true);
require __DIR__ . '/../../inc/oauth.php';
$c = require_bearer();
json_out(200, [
    'sujet'          => $c['sub'],
    'type'           => ctype_digit((string)$c['sub']) ? 'utilisateur' : 'service',
    'utilisateur'    => $c['preferred_username'] ?? null,
    'client'         => $c['client_id'] ?? null,
    'scopes'         => scope_list($c['scope'] ?? ''),
    'roles'          => $c['roles'] ?? null,
    'expire_dans_s'  => (int)$c['exp'] - time(),
]);
