<?php
// GET /api/resources.php : ressources et droits RBAC — scope « api.read »
define('API_MODE', true);
require __DIR__ . '/../../inc/oauth.php';
$c = require_bearer(['api.read']);
$res = q('SELECT id, name, locked FROM resources ORDER BY name')->fetchAll();
if (ctype_digit((string)$c['sub'])) {
    // Jeton d'un utilisateur : on applique SES droits RBAC (même moteur que le site)
    $out = array_map(fn($r) => ['ressource' => $r['name'], 'droits' =>
        array_values(array_filter(ACTIONS, fn($a) => decide((int)$c['sub'], (int)$r['id'], $a)[0]))], $res);
} else {
    // Jeton d'un service : liste seule, aucun droit utilisateur
    $out = array_map(fn($r) => ['ressource' => $r['name'], 'verrouillee' => (bool)$r['locked']], $res);
}
json_out(200, ['sujet' => $c['sub'], 'ressources' => $out]);
