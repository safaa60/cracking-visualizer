# Combien de temps pour cracker ton mot de passe ?

Une page unique, style terminal. On tape un mot de passe et on regarde en direct comment un pirate l'attaquerait : listes de fuites, dictionnaire, règles de mutation, masques, puis force brute sur carte graphique. Ensuite on peut vérifier si son email a fuité.

- 100 % statique : HTML, CSS et JavaScript. Pas de serveur, pas de dépendance.
- Le mot de passe ne quitte jamais le navigateur. Seuls les 5 premiers caractères de son hash SHA-1 partent vers Pwned Passwords (méthode k-anonymity).
- L'email part vers XposedOrNot seulement si la personne coche la case. Rien n'est stocké.
- Français et anglais (bouton FR/EN, ou `#en` à la fin de l'adresse).

## Les fichiers

| Fichier | À quoi il sert |
|---|---|
| `index.html` | La page |
| `config.js` | **Le seul fichier à modifier** : tes liens Gumroad et l'adresse du site |
| `assets/app.js` | L'analyse du mot de passe, l'animation, l'email, la carte PNG |
| `assets/i18n.js` | Tous les textes en français et en anglais |
| `assets/wordlist.js` | Les mots de passe courants utilisés pour l'attaque dictionnaire |
| `assets/style.css` | Le design |
| `og-image.png` | L'image qui s'affiche quand on partage le lien |

## Mettre en ligne sur GitHub Pages (gratuit)

1. Sur GitHub, clique sur **New repository**. Nom : `cracking-visualizer`. Coche **Public**. Clique sur **Create repository**.
2. Clique sur **uploading an existing file**. Glisse **le contenu** de ce dossier (pas le dossier lui-même : `index.html` doit être tout en haut). Clique sur **Commit changes**.
3. Va dans **Settings**, puis **Pages**. Choisis **Deploy from a branch**, branche **main**, dossier **/ (root)**. Clique sur **Save**.
4. Attends 1 à 2 minutes. Ton site est en ligne sur `https://safaa60.github.io/cracking-visualizer/`.

Si tu choisis un autre nom de repo, change aussi l'adresse dans `config.js` et dans la ligne `og:image` de `index.html`.

## Les services utilisés (gratuits, sans clé)

- **Pwned Passwords** (api.pwnedpasswords.com) : dit si un mot de passe est déjà dans des fuites. On n'envoie que 5 caractères du hash.
- **XposedOrNot** (api.xposedornot.com) : liste les fuites d'une adresse email. Limite : 25 vérifications par heure et par connexion. Si le service ne répond pas, la page propose haveibeenpwned.com et xposedornot.com.

Les deux ont été testés depuis un vrai navigateur le 8 décembre 2026 : ils acceptent les requêtes d'une page web.

## Comment le temps est calculé

La page cherche le chemin le plus court pour un attaquant :

1. mot de passe déjà fuité ;
2. mot courant (liste intégrée) ;
3. mot courant + règles (Majuscule, leet, année, symbole) ;
4. motifs : suites de clavier, dates, répétitions, phrases de passe ;
5. sinon, force brute sur tous les caractères.

Le nombre d'essais est divisé par la vitesse d'une RTX 4090 (benchmarks hashcat publics) selon le type de hash choisi. C'est une estimation pédagogique, inspirée de zxcvbn.

## Licence

MIT. Fais-en ce que tu veux.
