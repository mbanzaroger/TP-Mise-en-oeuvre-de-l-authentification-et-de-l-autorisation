<?php
// GET /api/users.php : liste des comptes — scope « api.admin » ET droit RBAC « administrer »
// Le scope dit ce que l'APPLICATION a le droit de demander ; le RBAC dit ce que
// l'UTILISATEUR a le droit de faire. Il faut les deux.
define('API_MODE', true);
require __DIR__ . '/../../inc/oauth.php';
$c = require_bearer(['api.admin']);
if (!ctype_digit((string)$c['sub']) || !decide((int)$c['sub'], ADMIN_RESOURCE, 'administrer')[0])
    json_out(403, ['error' => 'forbidden', 'error_description' => 'droit RBAC « administrer » requis sur la console']);
$users = q("SELECT u.login, u.full_name, u.active, GROUP_CONCAT(r.name ORDER BY r.name SEPARATOR ', ') roles
            FROM users u LEFT JOIN user_roles ur ON ur.user_id = u.id LEFT JOIN roles r ON r.id = ur.role_id
            GROUP BY u.id ORDER BY u.login")->fetchAll();
json_out(200, ['utilisateurs' => $users]);
