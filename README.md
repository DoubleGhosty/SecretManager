# SecretManager

Gestionnaire de secrets sécurisé (WPF / .NET 8)

## Table des matières

- [Présentation](#présentation)
- [Fonctionnalités principales](#fonctionnalités-principales)
- [Technologies et dépendances](#technologies-et-dépendances)
- [Structure du projet](#structure-du-projet)
- [Schéma de stockage (SQLite)](#schéma-de-stockage-sqlite)
- [Sécurité et cryptographie](#sécurité-et-cryptographie)
- [Configuration requise (variables d'environnement)](#configuration-requise-variables-denvironnement)
- [Installation et exécution](#installation-et-exécution)
  - [Via dotnet CLI](#via-dotnet-cli)
  - [Via Visual Studio (GUI)](#via-visual-studio-gui)
- [Développement et debug](#développement-et-debug)
- [Bonnes pratiques et conseils de sécurité](#bonnes-pratiques-et-conseils-de-sécurité)
- [Dépannage](#dépannage)
- [Contribuer](#contribuer)
- [Licence et contacts](#licence-et-contacts)


## Présentation

`SecretManager` est une petite application de bureau (WPF) destinée au stockage et à la vérification de secrets (mot de passe / clés) en local. Le logiciel met l'accent sur la sécurité : dérivation de clé robuste (Argon2id), étapes de "whitening" et HMAC en cascade avec peppers externes.

Cette application cible `.NET 8` et fonctionne comme une application cliente Windows (WPF).


## Fonctionnalités principales

- Interface graphique simple pour :
  - Entrer un nom de plateforme et un secret
  - Hasher et stocker le secret (format interne sécurisé)
  - Vérifier un secret contre un enregistrement stocké
- Stockage local dans une base SQLite
- Mécanisme crypto complet : HMAC-SHA3-512 en cascade + Memory whitening (SHA3 + BLAKE2b) + Argon2id
- Protection d'intégrité du binaire via `IntegrityWatchdog`
- Chargement des peppers cryptographiques via variables d'environnement (ne sont pas stockés dans le repo)


## Technologies et dépendances

- Plateforme : .NET 8
- UI : WPF
- Base : SQLite (`System.Data.SQLite` attendu)
- Crypto :
  - `Konscious.Security.Cryptography` (Argon2)
  - `BouncyCastle` (SHA3, BLAKE2b, HMAC-SHA3)

Paquets NuGet à vérifier / installer :

```bash
dotnet add package Konscious.Security.Cryptography
dotnet add package BouncyCastle
dotnet add package System.Data.SQLite
```

(utiliser les noms exacts des packages dans votre projet si différents)


## Structure du projet (high-level)

- `SecretManager/` (projet principal)
  - `Core/`
    - `CryptographyEngine.cs`  -> logique de création et vérification des secrets
    - `SecretRecord` (modèle de données)
  - `Infrastructure/`
    - `SQLiteRepository.cs` -> accès aux données SQLite (création de table, CRUD)
    - `EnvironmentSecretProvider.cs` -> lecture des peppers depuis les variables d'environnement
    - `IntegrityWatchdog.cs` -> vérification périodique de l'intégrité du binaire
  - `UI/`
    - `MainWindow.xaml` -> interface WPF


## Schéma de stockage (SQLite)

La base SQLite utilisée par `SQLiteRepository` contient une table `Secrets` avec le schéma suivant :

- `Id` (TEXT PRIMARY KEY) — GUID stocké en texte
- `PlatformName` (TEXT NOT NULL)
- `HashValue` (TEXT NOT NULL) — valeur encodée (nonce + hash dérivé)
- `TimestampCreation` (TEXT NOT NULL) — horodatage UTC en format ISO 8601
- `SecurityEntropyScore` (REAL NOT NULL) — score/indicateur associé au secret

La table est créée automatiquement par la méthode `Initialize()` du repository si elle n'existe pas.


## Sécurité et cryptographie (détails techniques)

Important : lire et comprendre avant modification.

Pipeline utilisé pour créer un hash (implémentation principale dans `CryptographyEngine`):

1. Génération d'un `nonce` aléatoire (64 octets) par appel cryptographique.
2. Construction de `base = password || DOMAIN_TAG || nonce` (encodé UTF-8).
3. Cascade HMAC-SHA3-512 :
   - `step1 = HMAC_SHA3_512(PEPPER_A, base)`
   - `step2 = HMAC_SHA3_512(PEPPER_B, step1)`
   - `step3 = HMAC_SHA3_512(PEPPER_C, step2)`
4. Memory whitening : calcul SHA3-512 et BLAKE2b-512 sur `step3`, XOR des deux digests, concaténation du nonce.
5. Argon2id final : dérivation avec paramètres robustes (Iterations=6, MemorySize≈256MB, Parallelism=8) et sortie de 96 octets.
6. Encodage final : nonce + hash dérivé sont encodés (format interne utilisé par `HashEncoding`).

Vérification : le même pipeline est reproduit avec le mot de passe fourni et le nonce décodé depuis le hash stocké ; comparaison en temps constant (`CryptographicOperations.FixedTimeEquals`).

Remarques :
- Les "peppers" (PEPPER_A/B/C) sont des secrets d'application distincts des mots de passe utilisateurs ; ils doivent rester hors dépôt et idéalement être fournis via des secrets sécurisés (gestionnaire de secrets, variables d'environnement, etc.).
- Le projet nettoie les buffers sensibles avec `CryptographicOperations.ZeroMemory` le plus possible.


## Configuration requise (variables d'environnement)

L'application attend trois variables d'environnement (hex) :

- `PEPPER_A`
- `PEPPER_B`
- `PEPPER_C`

Chaque variable doit être une chaîne hex valide (longueur paire). Ces valeurs sont converties en `byte[]` via `Convert.FromHexString`.

Exemples de génération de peppers (64 octets recommandés pour une clé HMAC) :

- Avec OpenSSL (Linux / macOS / WSL / Git Bash) :

```bash
# génère 64 octets -> 128 caractères hex
openssl rand -hex 64
```

- Avec PowerShell (Windows) :

```powershell
# génère 64 octets en hex
$hex = -join ((1..64) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
$hex
```

Définir les variables temporairement puis exécuter :

- PowerShell (session courante) :

```powershell
$env:PEPPER_A = "<hex-from-above>"
$env:PEPPER_B = "<hex>"
$env:PEPPER_C = "<hex>"
dotnet run --project SecretManager
```

- CMD (session courante) :

```cmd
set PEPPER_A=<hex>
set PEPPER_B=<hex>
set PEPPER_C=<hex>
dotnet run --project SecretManager
```

Pour un usage permanent, définir les variables dans les paramètres système Windows (ou via le gestionnaire de secrets de CI/CD).


## Installation et exécution

Pré-requis : SDK .NET 8, Visual Studio (optionnel), accès à NuGet.

### Via dotnet CLI

1. Ouvrir un terminal à la racine du repo.
2. Restaurer les packages :

```bash
dotnet restore
```

3. Construire :

```bash
dotnet build -c Release
```

4. Exécuter (avec variables d'environnement fournies) :

```bash
# définir PEPPER_* (voir section ci-dessus)
dotnet run --project SecretManager
```

### Via Visual Studio

1. Ouvrir la solution dans Visual Studio (2022/2023) qui supporte .NET 8.
2. Vérifier que les packages NuGet sont restaurés (Tools → NuGet Package Manager → Manage NuGet Packages).
3. Avant d'exécuter en mode Debug, configurer les variables d'environnement :
   - Project Properties → Debug → Environment variables (ajouter `PEPPER_A`, `PEPPER_B`, `PEPPER_C`)
4. Lancer (F5) ou exécuter la release.


## Développement et debug

- Points d'entrée UX : `UI/MainWindow.xaml` et son code-behind. L'UI appelle le moteur crypto et le repository.
- Logique crypto : `Core/CryptographyEngine.cs` — tests unitaires recommandés pour la compatibilité et la non-régression.
- Repository : `Infrastructure/SQLiteRepository.cs` — attention aux connexions et chemins de base de données.
- Intégrité : `Infrastructure/IntegrityWatchdog.cs` lance un thread qui vérifie périodiquement le hash du binaire et quitte l'application si altération détectée.

Conseils :
- Pendant le développement local, vous pouvez remplacer la lecture des peppers par des valeurs de test (mais ne commitez jamais de valeurs réelles dans le repo).
- Pour écrire des tests unitaires, isolez `CryptographyEngine` en injectant des peppers fixes. Testez les cas de vérification positive/négative et le bon encodage/décodage.


## Bonnes pratiques et conseils de sécurité

- Ne stockez jamais `PEPPER_*` dans le dépôt. Utilisez un coffre-fort de secrets pour production (Azure Key Vault, HashiCorp Vault, etc.).
- Choisissez des peppers suffisamment longs (au moins 32-64 octets) et générés de façon cryptographique.
- Sauvegardez la base SQLite dans un endroit sécurisé et avec sauvegardes chiffrées si nécessaire.
- Limitez les droits du fichier SQLite (permissions au niveau OS) pour réduire l'exposition.
- Soyez prudent avec `IntegrityWatchdog` lors du développement (il considère toute modification binaire comme compromission) — désactivez-le ou ajustez l'intervalle en dev.


## Dépannage

- Erreur : "Variable d'environnement manquante ou vide"
  - Vérifier que `PEPPER_A/B/C` sont bien définies et contiennent une chaîne hex valide.

- Erreur SQLite (verrouillage fichier, permission) :
  - Vérifier le chemin de la base de données, permissions d'accès, et que l'application n'est pas exécutée depuis un emplacement en lecture seule.

- L'application se ferme immédiatement / Message d'intégrité :
  - Si vous exécutez en dev et que vous recompilez l'assembly pendant que l'app tourne, `IntegrityWatchdog` peut détecter la différence. Désactiver pour debug si nécessaire.


## Contribuer

- Fork & PR standard.
- Pour des modifications crypto, documenter et justifier toute variation de paramètres (Argon2, tailles, etc.).
- Ajouter des tests unitaires pour toute logique critique (hash, encodage/decodage, repository).


## Licence et contacts

- Ce dépôt ne contient pas de licence explicite par défaut.
- Auteur : `Léo BENGHIAT`.
