<?php
// POST /api/paiement.php : réservé aux services — scope « paiement.write »
define('API_MODE', true);
require __DIR__ . '/../../inc/oauth.php';
if ($_SERVER['REQUEST_METHOD'] !== 'POST') json_out(405, ['error' => 'method_not_allowed']);
$c = require_bearer(['paiement.write']);
$montant = filter_var($_POST['montant'] ?? null, FILTER_VALIDATE_FLOAT, ['options' => ['min_range' => 0.01]]);
if ($montant === false) json_out(400, ['error' => 'invalid_request', 'error_description' => 'montant invalide']);
audit((string)$c['sub'], 'paiement', 'API paiement', true, "Paiement de $montant €");
json_out(201, ['statut' => 'paiement accepté', 'montant' => $montant, 'par' => $c['sub']]);
