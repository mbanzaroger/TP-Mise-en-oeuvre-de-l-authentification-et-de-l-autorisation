<?php
// =====================================================================
//  Page de vérification du mTLS
//  Traefik a déjà vérifié le certificat du client (TLSOption "mtls") et
//  transmet son identité dans l'en-tête X-Forwarded-Tls-Client-Cert-Info.
//  Sur les autres entrées, cet en-tête est supprimé par Traefik
//  (middleware strip-client-cert) : un client ne peut pas le forger.
// =====================================================================
require __DIR__ . '/../inc/bootstrap.php';

// Format (encodé URL) : Subject="CN=amartin,O=...";Issuer="CN=TP Client CA";NB="1764...";NA="..."
function client_cert_info(): ?array {
    $raw = $_SERVER['HTTP_X_FORWARDED_TLS_CLIENT_CERT_INFO'] ?? '';
    if ($raw === '') return null;
    $info = [];
    preg_match_all('/(\w+)="([^"]*)"/', urldecode($raw), $m, PREG_SET_ORDER);
    foreach ($m as [, $k, $v]) $info[$k] = $v;
    return $info ?: null;
}
function dn_part(string $dn, string $key): string {
    return preg_match('/(?:^|,)' . $key . '=([^,]+)/', $dn, $m) ? $m[1] : '—';
}
function ts(?string $t): string { return $t && ctype_digit($t) ? date('d/m/Y H:i', (int)$t) . ' UTC' : '—'; }

$c = client_cert_info();
$u = current_user();
page_start('Authentification mutuelle (mTLS)', $u);
?>
<?php if ($c): $subj = $c['Subject'] ?? ''; $iss = $c['Issuer'] ?? ''; ?>
<div class="verdict ok"><b>mTLS RÉUSSI</b>
  <p>Le serveur a vérifié votre certificat client, et votre client a vérifié le certificat du serveur.</p></div>
<div class="grid">
<div class="card"><h2>1. Le client s'est authentifié</h2>
<table class="stack"><tbody>
  <tr><th>Identité (CN)</th><td><b><?= e(dn_part($subj, 'CN')) ?></b></td></tr>
  <tr><th>Organisation</th><td><?= e(dn_part($subj, 'O')) ?></td></tr>
  <tr><th>Service (OU)</th><td><?= e(dn_part($subj, 'OU')) ?></td></tr>
  <tr><th>Signé par</th><td><?= e(dn_part($iss, 'CN')) ?></td></tr>
  <tr><th>Valide du</th><td><?= e(ts($c['NB'] ?? null)) ?></td></tr>
  <tr><th>Expire le</th><td><?= e(ts($c['NA'] ?? null)) ?></td></tr>
  <tr><th>N° de série</th><td><code><?= e($c['SerialNumber'] ?? '—') ?></code></td></tr>
</tbody></table></div>
<div class="card"><h2>2. Le serveur s'est authentifié</h2>
  <p>Certificat <b>rbac-tls</b> émis par <b>TP RBAC Root CA</b> (cert-manager), présenté au client pendant la même poignée de main TLS.</p>
  <p class="note">Les deux vérifications ont eu lieu avant le moindre échange HTTP : sans certificat client valide, la connexion est coupée et cette page n'est jamais atteinte.</p>
</div>
</div>
<?php else: ?>
<div class="verdict no"><b>PAS DE mTLS</b>
  <p>Aucun certificat client n'a été présenté sur cette entrée.<br>Utilisez <code>https://mtls.localhost:9443/mtls.php</code> avec un certificat client.</p></div>
<?php endif ?>
<?php page_end();
