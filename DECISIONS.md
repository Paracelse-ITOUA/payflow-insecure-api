# Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

Author(s): *Paracelse ITOUA & Martin LAUNES*  

## 1. C1 - Secret Management & Git

Nous avons fais le choix de démarrer d'un clone propre (`git clone --no_local` avant d'éxécuter `git-filter-repo`) afin valider l'absence de secrets détectés par Gitleaks et TruffleHog avant commit.
Nous avons conservé une référence locale pour les preuves d'audit avant/après, comme pour l'ajout de notre fichier /gitleaks.toml :
<img width="2162" height="839" alt="image" src="https://github.com/user-attachments/assets/1a496b04-e8ab-4db9-9f0d-53279cf79794" />

#### Preuve locale de révocation de secret (PAT GitHub temporaire)
##### Avant
<img width="2012" height="502" alt="image" src="https://github.com/user-attachments/assets/9c22084a-b509-4079-b01b-1de6e4788939" />

##### Après
<img width="1999" height="341" alt="image" src="https://github.com/user-attachments/assets/252f8b10-8c21-481c-b965-748babe6c86b" />


##### Exception Gitleaks pour la clé Stripe factice du fichier `tests/test_api.py` :
Nous n'avons pas exclu tout le fichier de test mais utiliser ces 3 confitions pour cibler le secret dans le fichier .gitleaks.toml
```
 (AND) : règle stripe-access-token, chemin tests/test_api.py et valeur exacte de la clé factice
```


## 2. C2 — SAST & Requalification

##### Exception MD5 
La ligne suivante a permis d'exclure le Hash en MD5 qui déclenchait une alerte:
# nosemgrep: python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5

##### Vunérabilités corrigées (Source → Sanitizer → Sink)

```
GET /transactions/{merchant_id} — SQLi : f-string → requête paramétrée  (la valeur n'est jamais interprétée comme du SQL).

GET /diagnostics/check-host — Injection de commande : liste blanche regex ^[A-Za-z0-9.-]{1,253}$ (HTTP 400 sinon) + suppression du sink : subprocess/echo remplacés par une simple chaîne Python (aucun processus externe, compatible distroless sans /bin/echo).

POST /webhooks/parse-config — Désérialisation : yaml.Loader → yaml.safe_load (tags !!python/object/apply refusés, HTTP 400).
```

## 3. C3 - SCA & Supply Chain

Nous n'avons utilisé aucun .trivyignore, mais corrigés les versions des alertes qui apparaissaient dans vuln_export.json comme par exemple la dépendance de FastAPI, starlette 0.35.1.

## 4. C4 - Container Security

Nous avons choisi Chainguard plutôt que les deux bases proposées car sa version Distroless nous permet réellement du durcir le container en évitant les outils superflus ou qui peuvent être détourné de leur utilisation par des attaquants.

| Critère | ❌ Avant | ✅ Après | Bénéfice |
|---|---|---|---|
| Image de base | Python 3.12 | Chainguard Distroless | Surface d'attaque minimale |
| Taille | 1 821,34 MB | 166,51 MB | **−90,86 %** |
| UID / GID | `0:0` (root) | `65532:65532` | Moindre privilège |
| Shell, curl, wget, nc, vim, pip | Présents | Absents | Réduction des outils exploitables |
| Paquets système | 476 | 31 | **−93,49 %** |
| Vulnérabilités HIGH | 513 | 0 | **−100 %** |
| Vulnérabilités CRITICAL | 6 | 0 | **−100 %** |
| Intégrité des images de base | Tag mutable | Digest SHA256 | Protection Supply Chain |
| `.dockerignore` | Absent | Présent | Exclusion des fichiers inutiles |

```
**Validation :** 6/6 tests pytest réussis.

**Quality Gate :** Trivy bloque toute vulnérabilité HIGH/CRITICAL
corrigeable (`exit-code: 1`, `ignore-unfixed: true`).

**Limite :** zéro vulnérabilité détectée.
```

## 5. C5 - Audit IaC Cloud & K8s


| Critère | ❌ Avant | ✅ Après | Bénéfice |
|---|---|---|---|
| Bucket GCS | Public (`allUsers`) | Privé | Confidentialité |
| Versioning GCS | Désactivé | Activé | Récupération des données |
| Journalisation | Absente | Activée | Traçabilité |
| Firewall SSH | `0.0.0.0/0` | Google IAP | Accès restreint |
| PostgreSQL | Exposé sur Internet | IP privée / VPC dédié | Isolation réseau |
| Chiffrement réseau | SSL désactivé | TLS obligatoire + certificat client | Communications sécurisées |
| Sauvegardes SQL | Désactivées | Backups + PITR | Résilience |
| PostgreSQL | Version 15 | Version 18 | Maintien en sécurité |
| **Kubernetes** | | | |
| Utilisateur | Root (UID 0) | Non-root (UID 65532) | Moindre privilège |
| Mode privilégié | Activé | Désactivé | Isolation |
| Élévation de privilèges | Autorisée | Interdite | Protection des privilèges |
| Capabilities Linux | Par défaut | `drop: ALL` | Surface d'attaque réduite |
| Filesystem | Lecture/écriture | Lecture seule | Protection du système |
| Seccomp | Non configuré | `RuntimeDefault` | Filtrage des appels système |
| Ressources CPU/RAM | Illimitées | Requests + Limits | Protection contre l'épuisement |
| Image Docker | `latest` | Digest SHA256 (GHCR) | Intégrité de l'image |
| Réseau | Non segmenté | NetworkPolicy | Cloisonnement |
| Healthchecks | Absents | Liveness + Readiness | Disponibilité |
### Kubernetes

| Critère | ❌ Avant | ✅ Après | Bénéfice |
|---|---|---|---|
| Utilisateur | Root (UID 0) | Non-root (UID 65532) | Moindre privilège |
| Mode privilégié | Activé | Désactivé | Isolation |
| Élévation de privilèges | Autorisée | Interdite | Protection des privilèges |
| Capabilities Linux | Par défaut | `drop: ALL` | Surface d'attaque réduite |
| Filesystem | Lecture/écriture | Lecture seule | Protection du système |
| Seccomp | Non configuré | `RuntimeDefault` | Filtrage des appels système |
| Ressources CPU/RAM | Illimitées | Requests + Limits | Protection contre l'épuisement |
| Image Docker | `latest` | Digest SHA256 (GHCR) | Intégrité de l'image |
| Réseau | Non segmenté | NetworkPolicy | Cloisonnement |
| Healthchecks | Absents | Liveness + Readiness | Disponibilité |
| Service Account Token | Montage automatique | Désactivé | Protection de l'API Kubernetes |

### Résultats Checkov — Avant / Après

| Indicateur | ❌ Avant | ✅ Après |
|---|---:|---:|
| Terraform — PASS | 24 | 48 |
| Terraform — FAIL | 23 | **0** |
| Kubernetes — PASS | 70 | 89 |
| Kubernetes — FAIL | 19 | **0** |
| **Total PASS** | **94** | **137** |
| **Total FAIL** | **42** | **0** |
| **Exceptions (SKIP)** | **0** | **0** |

### Décisions techniques

| Choix | Justification |
|---|---|
| Checkov 3.4.15 épinglé | Maîtrise de la version du scanner |
| `soft_fail: false` | Quality Gate bloquante |
| Export SARIF | Disponible dans Actions > Artifacts
| Aucune exception Checkov | Correction effective des violations |

**Bilan :** 42 violations corrigées, 137 contrôles réussis, aucune exception.

**Limite :** conformité statique validée.

## 6. C6 - Priorisation P0 à P4


**Score = Contexte × Sévérité × Exploitabilité**

### Comparaison des résultats

| Priorité | SLA | Mock enrichi | Trivy brut |
|---|---|---:|---:|
| 🔴 P0 | < 24 h | 2 | 0 |
| 🟠 P1 | 7 jours | 2 | 0 |
| 🟡 P2 | 30 jours | 2 | 12 |
| 🔵 P3 | 90 jours | 3 | 16 |
| ⚪ P4 | Clôturé | 3 | 0 |
| **Total** | | **12** | **28** |

### Métadonnées manquantes

| Critère | Mock enrichi | Trivy brut | Impact |
|---|---|---|---|
| CVE / CVSS | ✅ | ✅ | Gravité technique |
| Contexte d'actif | ✅ | ❌ | Criticité métier inconnue |
| CISA KEV | ✅ | ❌ | Exploitation active non évaluée |
| Reachability | ✅ | ❌ | Atteignabilité non évaluée |

### Limites du CVSS brut

| Exemple issu du Mock | CVSS | Calcul | Priorité |
|---|---:|---|---|
| `xz-utils` non atteignable | 10,0 | 3 × 3 × 0 = 0 | P4 |
| `starlette` exploitée sur une API publique | 8,7 | 3 × 2 × 3 = 18 | P0 |
