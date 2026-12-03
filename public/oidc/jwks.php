<?php
// JWKS : clés PUBLIQUES qui permettent à n'importe quelle API de vérifier
// la signature des jetons, sans connaître la clé privée.
define('API_MODE', true);
require __DIR__ . '/../../inc/oauth.php';
signing_key();   // crée la clé au premier appel
$keys = array_map('public_jwk', q('SELECT * FROM jwk_keys WHERE active = 1')->fetchAll());
json_out(200, ['keys' => $keys]);
