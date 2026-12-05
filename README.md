# Mon Site

Site web personnel en Rust : accueil public, comptes utilisateurs, espace profil
et administration de pages HTML personnalisées.

Le projet est volontairement compact : un seul binaire, une base SQLite, aucune
dépendance front-end externe. Les pages système sont minifiées et compressées en
Brotli **à la compilation**, puis embarquées dans le binaire.

## Fonctionnalités

- Inscription et connexion avec mots de passe hachés en **Argon2id**.
- Sessions serveur (jeton aléatoire de 256 bits, stocké haché en base) valables 30 jours.
- Protection CSRF sur les formulaires sensibles.
- Limitation de débit : 10 tentatives de connexion et 5 inscriptions par minute et par IP.
- Profil : changement de pseudo et de mot de passe, révocation des autres sessions.
- Administration : création, remplacement et suppression de pages HTML.
- Pages personnalisées minifiées, compressées en Brotli et servies avec ETag.
- Pages système pré-compressées avec ETag et en-têtes de sécurité (CSP, `nosniff`,
  `Referrer-Policy`).
- SQLite en mode WAL, base créée et migrée automatiquement au démarrage.
- Image Docker statique (musl) d'environ 15 Mo.

## Stack

| Élément        | Technologie                          |
|----------------|--------------------------------------|
| Langage        | Rust 2021                            |
| Serveur HTTP   | Axum 0.7 / Tokio                     |
| Templates      | Askama (profil, admin) + build.rs    |
| Base de données| SQLite via rusqlite (bundled)        |
| Mots de passe  | Argon2id                             |
| Compression    | Brotli                               |

## Structure

```text
.
├── build.rs              # Minification + compression des pages système
├── src/
│   ├── main.rs           # Routes, authentification, administration, SQLite
│   └── cssmin.rs         # Minification CSS et HTML
├── templates/            # Pages Askama et pages système
├── static/style.css      # CSS source
├── deploy/               # Caddyfile et unité systemd
├── Dockerfile
└── compose.yml
```

`build.rs` lit `templates/` et `static/style.css`. Ces fichiers sont donc
nécessaires à la compilation, même si les pages sont ensuite embarquées dans le
binaire.

## Prérequis

- Rust stable (édition 2021)
- Pas de base de données à installer : SQLite est compilé avec le binaire

## Développement

```bash
cargo run
```

Par défaut :

- écoute sur `127.0.0.1:8080`
- base SQLite dans `./site.db`

Pour autoriser les cookies non `Secure` en HTTP local :

```bash
SITE_INSECURE_COOKIES=1 cargo run
```

## Configuration

| Variable                | Défaut            | Rôle                                                              |
|-------------------------|-------------------|-------------------------------------------------------------------|
| `SITE_DB`               | `site.db`         | Chemin de la base SQLite                                          |
| `SITE_BIND`             | `127.0.0.1:8080`  | Adresse et port d'écoute                                          |
| `SITE_ADMIN`            | absent            | Pseudo promu administrateur au démarrage                          |
| `SITE_INSECURE_COOKIES` | absent            | Si défini, retire l'attribut `Secure` du cookie de session        |
| `SITE_NO_MINIFY`        | absent            | Si défini, sert les pages uploadées sans minification (diagnostic) |

### Créer le premier administrateur

1. Démarrer le serveur et créer un compte via `/register`.
2. Redémarrer avec `SITE_ADMIN=<pseudo>`.
3. Le compte est promu administrateur au démarrage.
4. Retirer la variable ensuite : la promotion est enregistrée en base.

## Routes

| Méthode | Route                  | Accès       | Description                              |
|---------|------------------------|-------------|------------------------------------------|
| `GET`   | `/`                    | Public      | Accueil (variante selon la session)      |
| `GET`   | `/register`            | Public      | Formulaire d'inscription                 |
| `POST`  | `/register`            | Public      | Création de compte                       |
| `GET`   | `/login`               | Public      | Formulaire de connexion                  |
| `POST`  | `/login`               | Public      | Connexion                                |
| `POST`  | `/logout`              | Connecté    | Déconnexion                              |
| `GET`   | `/profil`              | Connecté    | Profil et actions                        |
| `POST`  | `/profil/username`     | Connecté    | Changement de pseudo                     |
| `POST`  | `/profil/password`     | Connecté    | Changement de mot de passe               |
| `GET`   | `/admin`               | Admin       | Liste et gestion des pages               |
| `POST`  | `/admin/pages`         | Admin       | Création ou remplacement d'une page      |
| `POST`  | `/admin/pages/delete`  | Admin       | Suppression d'une page                   |
| `GET`   | `/*`                   | Public      | Page personnalisée, sinon 404            |

## Pages personnalisées

L'administration accepte un fichier HTML (1,4 Mo maximum) associé à un chemin :

- chemin commençant par `/`, 100 caractères maximum ;
- caractères autorisés : lettres, chiffres, `.`, `_`, `-`, `/` ;
- pas de `..`, de `//` ni de slash final ;
- chemins réservés : `/`, `/login`, `/register`, `/logout`, `/profil`, `/admin`.

À l'envoi, le HTML est minifié puis compressé en Brotli. Le contenu original est
conservé en base afin de pouvoir être retraité automatiquement au redémarrage
lorsqu'une amélioration du pipeline est déployée.

Les pages personnalisées sont servies avec `Cache-Control: public, no-cache` et
un ETag : le navigateur revalide et reçoit un `304` tant que la page n'a pas
changé. Contrairement aux pages système, aucune CSP n'est appliquée à ces pages,
puisqu'elles peuvent contenir leurs propres styles et scripts.

## Déploiement Docker

```bash
docker compose up -d --build
```

Le `compose.yml` fourni :

- expose le port `8080` ;
- monte le volume `mon-site-data` sur `/data` ;
- définit `SITE_ADMIN=arthur` (à adapter puis à retirer).

L'image finale tourne avec l'utilisateur non privilégié `65534`, sur Alpine, avec
un binaire statique et un `HEALTHCHECK` sur `/`.

## Déploiement systemd + Caddy

Le dossier `deploy/` contient :

- `mon-site.service` : unité systemd durcie (utilisateur `www-data`,
  `StateDirectory=site`, protection du système, limite mémoire 100 Mo) ;
- `Caddyfile` : reverse proxy avec compression et HSTS.

L'unité suppose :

- binaire : `/opt/site/mon-site`
- base : `/var/lib/site/site.db`

Adapter ces chemins et le nom de domaine avant utilisation.

## Sauvegarde

La base contient les comptes, les sessions et les pages personnalisées. Sauvegarder
le fichier SQLite (et, en mode WAL, les fichiers `-wal` et `-shm` associés) ou
utiliser un snapshot cohérent :

```bash
sqlite3 site.db ".backup 'site-backup.db'"
```

## Sécurité

- Les mots de passe ne sont jamais stockés en clair.
- Les sessions sont stockées sous forme de hash SHA-256 et peuvent être révoquées.
- Les formulaires de profil et d'administration vérifient un jeton CSRF.
- La limitation de débit s'applique par IP, avec prise en charge de
  `X-Forwarded-For` derrière un reverse proxy.
- En production, servir le site derrière HTTPS et conserver les cookies `Secure`.
- Les pages HTML personnalisées sont insérées telles quelles (après minification) :
  ne les créer qu'avec du contenu de confiance.
