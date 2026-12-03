# TP – Communication sécurisée entre deux services (mTLS)

Objectifs :
1. Deux services
2. Certificats client / serveur
3. Communication sécurisée

Prérequis : le cluster du TP cert-manager (`bash k8s/deploy.sh`).

---

## Architecture

```
            namespace tp-services
┌────────────────────────────────────────────────────────────────┐
│                                                                │
│  service-commandes  ═════ mTLS (TLS 1.3) ═════►  api-paiement   │
│  (curl, toutes les 10 s)                        (nginx :8443)  │
│  certificat CLIENT                              certificat SERVEUR
│  CN=service-commandes                           DNS=api-paiement.tp-services.svc
│  usage : client auth                            usage : server auth
│        ▲                                               ▲       │
│        └──────────── TP Services CA ───────────────────┘       │
│                     (cert-manager, Issuer services-ca-issuer)  │
└────────────────────────────────────────────────────────────────┘
```

| Rôle | Service | Certificat | Ce qu'il vérifie |
|---|---|---|---|
| Client | `service-commandes` | `service-commandes-tls` (client auth) | que le serveur a un certificat signé par la CA des services **et** au nom `api-paiement.tp-services.svc` |
| Serveur | `api-paiement` | `api-paiement-tls` (server auth) | que le client a un certificat signé par la CA des services (**authentification**), puis que son CN est `service-commandes` (**autorisation**) |

Fichier : `k8s/70-services-mtls.yaml` (CA, 3 certificats, configuration nginx, 2 services, pod de test).

---

## 1. Déployer et vérifier

```bash
git pull
bash k8s/services-mtls.sh
```

| Test | Résultat attendu |
|---|---|
| service-commandes → api-paiement | **200** : `"statut":"OK"`, client `CN=service-commandes`, `"verification":"SUCCESS"`, `TLSv1.3` |
| pod sans certificat client | **401** : aucun certificat client |
| intrus : certificat au **nom** de service-commandes mais signé par une CA pirate | **401** : certificat non reconnu |
| service-inconnu : certificat valide de la bonne CA | **403** : authentifié mais **non autorisé** |
| client qui appelle le serveur par son IP | refusé par le client (curl 60) : nom absent du certificat serveur |
| client sans la CA des services | refusé par le client (curl 60) |
| HTTP en clair vers le port 8443 | **400** : TLS obligatoire |

Suivre les échanges en direct :
```bash
kubectl -n tp-services logs -f deploy/service-commandes
```

## 2. À la main

```bash
kubectl -n tp-services get certificate
kubectl -n tp-services get secret api-paiement-tls -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -text | grep -A1 -E "Subject:|Issuer:|Alternative|Extended Key"
kubectl -n tp-services exec deploy/service-commandes -- \
  curl -s --cacert /tls/ca.crt --cert /tls/tls.crt --key /tls/tls.key https://api-paiement.tp-services.svc:8443/paiement
```

## 3. Renouvellement

Les certificats des services durent 24 h et sont renouvelés 8 h avant expiration, avec une nouvelle clé.
- Le client relit ses fichiers à chaque appel : le nouveau certificat est utilisé tout de suite.
- nginx relit ses certificats toutes les 5 minutes (`nginx -s reload`) : pas de redémarrage.

Forcer un renouvellement et vérifier que la communication continue :
```bash
kubectl -n tp-services delete secret service-commandes-tls api-paiement-tls
kubectl -n tp-services get certificate -w          # Ready revient à True
kubectl -n tp-services logs -f deploy/service-commandes
```

---

## Notions à retenir

- **Certificat serveur / certificat client** : même format X.509, mais un usage différent
  (`server auth` / `client auth`) et un contenu différent (noms DNS pour le serveur, identité du service pour le client).
- **Authentification ≠ autorisation** : le mTLS prouve *qui* appelle (401 si l'identité n'est pas prouvée) ;
  le serveur décide ensuite *ce qu'il a le droit de faire* (403). C'est le même principe que le RBAC du premier TP.
- **Une CA dédiée** : seule la CA des services peut délivrer une identité de service. Porter le bon nom
  ne suffit pas : l'intrus au nom de `service-commandes` est refusé car sa CA n'est pas reconnue.
- **Vérification du nom du serveur** : le client vérifie que le certificat couvre le nom appelé. Cela empêche
  un autre service de se faire passer pour `api-paiement`.
- **Zéro confiance** : être dans le même cluster ne donne aucun droit ; chaque appel est authentifié et chiffré.
  En production, un maillage de services (Istio, Linkerd) automatise exactement ce mécanisme pour tous les services.

## Questions pour le compte rendu

1. Quelles différences entre le certificat de `api-paiement` et celui de `service-commandes` ?
2. Pourquoi l'intrus est-il refusé alors que son certificat porte le nom `service-commandes` ?
3. Pourquoi `service-inconnu` obtient-il 403 et non 401 ?
4. Que vérifie le client lorsqu'il se connecte au serveur ? Que se passe-t-il s'il appelle le serveur par son adresse IP ?
5. Comment les certificats sont-ils renouvelés sans interrompre la communication ?
