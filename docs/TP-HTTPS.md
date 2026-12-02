# TP – Analyse et mise en œuvre de HTTPS

Objectifs :
1. Analyser une connexion HTTPS : google.com, github.com, cesi.fr
2. Comprendre les certificats
3. Vérifier la chaîne de confiance : certificat, CA, expiration, version TLS

---

## 1. Analyse automatique

```bash
bash scripts/analyse-https.sh                                # google.com github.com cesi.fr
bash scripts/analyse-https.sh google.com localhost:8443      # comparer avec notre site
```

Le script affiche le résultat et l'écrit dans `docs/analyse-https.md` (à joindre au compte rendu).
Pour chaque site il donne : version TLS et chiffrement négociés, versions TLS acceptées ou refusées,
certificat (sujet, CA émettrice, domaines, clé, signature, dates, jours restants),
chaîne de confiance niveau par niveau, résultat de `openssl verify`, en-tête HSTS.

---

## 2. Les mêmes analyses à la main

**Connexion et version TLS**
```bash
openssl s_client -connect github.com:443 -servername github.com </dev/null 2>/dev/null | grep -E "Protocol|Cipher|Verify return"
```

**Versions TLS refusées par le serveur**
```bash
openssl s_client -connect github.com:443 -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0' </dev/null   # échec attendu
openssl s_client -connect github.com:443 -tls1_3 </dev/null 2>/dev/null | grep Protocol     # TLSv1.3
```

**Certificat : sujet, émetteur, validité**
```bash
echo | openssl s_client -connect cesi.fr:443 -servername cesi.fr 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
```

**Chaîne complète envoyée par le serveur**
```bash
openssl s_client -connect google.com:443 -servername google.com -showcerts </dev/null 2>/dev/null | grep -E "^ *[0-9] s:|^ *i:"
```
`s:` = sujet du certificat, `i:` = qui l'a signé. Chaque `i:` doit être le `s:` de la ligne suivante.

**Jours avant expiration**
```bash
end=$(echo | openssl s_client -connect google.com:443 -servername google.com 2>/dev/null | openssl x509 -noout -enddate | cut -d= -f2)
echo $(( ($(date -d "$end" +%s) - $(date +%s)) / 86400 )) jours
```

**Dans le navigateur** : cadenas à gauche de l'adresse → *La connexion est sécurisée* → *Le certificat est valide*
→ onglet *Détails* : hiérarchie (chaîne), dates, émetteur. Outils de développement (F12) → onglet *Sécurité* : version TLS.

---

## 3. Notions à retenir

**Certificat X.509** : document qui lie une clé publique à un nom de domaine. Il contient le sujet,
les domaines couverts (SAN), la clé publique, l'émetteur, les dates de validité, et la signature de l'émetteur.

**Autorité de certification (CA)** : organisme qui signe les certificats après avoir vérifié que le demandeur
contrôle bien le domaine. Exemples : Let's Encrypt, DigiCert, Sectigo, Google Trust Services.

**Chaîne de confiance** :
```
CA racine          (auto-signée, préinstallée dans le système / le navigateur)
   └── CA intermédiaire   (signée par la racine, envoyée par le serveur)
          └── Certificat du site   (signé par l'intermédiaire, envoyé par le serveur)
```
Le navigateur remonte les signatures jusqu'à une racine qu'il connaît déjà.
La racine reste hors ligne et à l'abri : si une intermédiaire est compromise, on la révoque sans toucher à la racine.

**Vérifications faites par le navigateur** : signature de chaque maillon, domaine présent dans le SAN,
dates de validité, révocation (OCSP / CRL), algorithmes acceptables.

**Expiration** : les certificats publics durent de moins en moins longtemps. Règle du CA/Browser Forum
(vote SC-081v3) : 398 jours maximum avant le 15/03/2026, **200 jours depuis le 15/03/2026**,
puis 100 jours au 15/03/2027 et 47 jours au 15/03/2029. Des durées courtes limitent les dégâts en cas de vol de la clé privée,
d'où le renouvellement automatique (ex. Let's Encrypt, 90 jours).

**Versions TLS** : TLS 1.0 et 1.1 sont obsolètes (RFC 8996). TLS 1.2 reste accepté,
TLS 1.3 est plus rapide (1 aller-retour) et retire les algorithmes faibles.

**HSTS** : en-tête qui oblige le navigateur à n'utiliser que HTTPS pour le domaine, ce qui bloque les attaques par rétrogradation vers HTTP.

**Certificat auto-signé** (notre site en développement) : le chiffrement fonctionne,
mais aucune CA ne garantit l'identité du serveur → avertissement du navigateur,
`openssl verify` répond `error 18 ... self-signed certificate`.

---

## 4. Trame du compte rendu

| Critère | google.com | github.com | cesi.fr | notre site |
|---|---|---|---|---|
| Version TLS négociée | | | | |
| TLS 1.0 / 1.1 refusés ? | | | | |
| CA émettrice | | | | auto-signé |
| CA racine | | | | — |
| Nombre de niveaux | | | | 1 |
| Type de clé | | | | RSA 2048 |
| Expire le / jours restants | | | | |
| Durée totale du certificat | | | | 365 j |
| Domaines couverts (SAN) | | | | |
| HSTS | | | | oui |
| `openssl verify` | | | | error 18 |

Questions d'analyse :
1. Pourquoi les trois sites n'utilisent-ils pas la même CA ?
2. Pourquoi la CA racine n'est-elle pas envoyée par le serveur ?
3. Que se passerait-il si le certificat intermédiaire manquait ?
4. La durée totale de chaque certificat respecte-t-elle la limite de 200 jours ? Pourquoi raccourcir ces durées ?
5. Pourquoi notre certificat auto-signé déclenche-t-il un avertissement alors que la connexion est chiffrée ?
