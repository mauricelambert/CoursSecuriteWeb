## Challenge 1

1. Ouvrir le site suivant: [flag1](http://127.0.0.1:8080/flag1)
2. Rechercher le **flag** caché dans le code source de la page.

## Challenge 2

1. Ouvrez les outils de développement puis sélectionnez l'onglet **Console**.
2. Exécutez la *commande* suivante: `alert(atob("RkxBR3tKYVZhU2NSaVB0X0lTX0lOQ1JFRElCTEUhfQ=="));`

## Challenge 3

Dans ce challenge, vous allez créer une page Web simple et observer que le contenu affiché n'est pas forcément écrit directement dans le fichier HTML.

1. Ouvrez votre éditeur de texte.
2. Créez un fichier nommé `index.html`.
3. Copiez-collez le code suivant:

```html
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>Challenge HTML</title>
</head>

<body>

<h1>Challenge 3</h1>

<div id="flag"></div>

<script>
const codes = [70, 76, 65, 71, 123, 72, 84, 77, 76, 95, 73, 83, 95, 73, 78, 84, 69, 82, 80, 82, 69, 84, 69, 68, 125];
let flag = "";
for (const c of codes) {
    flag += String.fromCharCode(c);
}
document.getElementById("flag").textContent = flag;
</script>

</body>
</html>
```

4. Enregistrez le fichier.
5. Ouvrez-le dans votre navigateur.

## Challenge 4

Ouvrez le chemin (*path*) `/challenge1` sur le nom d'hôte (*hostname*) `localhost` avec le port `8080`.

## Challenge 5

Votre ami vous a fourni une URL avec authentification pour accéder à une donnée secrète. Malheureusement il a dû se tromper dans l'URL car les données d'authentification ne semblent pas arriver jusqu'au serveur... En comprenant le fonctionnement du protocole HTTP et l'interprétation de l'URL corrigez l'erreur.

> L'identifiant et le mot de passe sont corrects, le chemin, le protocole ainsi que le nom du serveur et le port sont également corrects.

Voici l'URL: http://localhost:8080/challenge2#admin:pass

## Challenge 6

Cette fois le flag n'est plus caché dans la page HTML, cette fois il est dans la communication HTTP, serez-vous capable de le retrouver ?

## Challenge 7

Et lorsque le serveur HTTP est non conforme ? Serez-vous capable de requêter le serveur sur la page `/challenge4` avec la méthode `FLAG` et le *Host* à `flag.local` ?

## Challenge 8

Trouvez le mot de passe de l'utilisateur `admin` du `/challenge5`.

Après le premier niveau, vous pouvez continuer le challenge avec les niveaux suivants.

## Challenge 9

1. Authentifiez-vous sur le `/challenge6` avec `admin` et `pass`.
2. Injectez une balise `script` dans la page HTML `home`.

> Comment le serveur peut-il bien connaître votre nom d'utilisateur alors que vous n'envoyez plus les données d'authentification ?

## Challenge 10

Dans le `/challenge7`, trouvez le mot de passe de l'utilisateur caché.

> Vous pourrez trouver facilement un nouveau niveau pour le challenge 5.  
> Vous avez 3 flags écrits en clair dans la base de données. Ne vous arrêtez pas à un seul flag.

## Challenge 11

Vous avez résolu les challenges de 1 à 10 sur les chemins (*path*) `/challenge1`, `/challenge2`, ..., `/challenge7`. Êtes-vous sûr qu'il n'en existe pas d'autres ?

## Challenge 12

Il y a une page de messagerie sur le serveur. Elle contient plusieurs vulnérabilités, peut-être pourriez-vous la contraindre à envoyer un message contenant un exploit vous permettant de détourner sa session.

> Dans ce challenge vous utilisez deux vulnérabilités pour remplir votre objectif.

## Challenge 13

Exploitez les XSS dans les pages d'erreur 404 en GET et en POST. Dans un premier temps cherchez la vulnérabilité et dans un deuxième temps trouvez comment les exploiter.

## Challenge 14

Sur la page `/challenge7` vous avez trouvé des injections, êtes-vous sûr de les avoir toutes trouvées ? Et êtes-vous sûr de les avoir exploitées ? Vous aurez besoin d'utiliser le proxy.

> L'exploit n'est pas très stable vous aurez probablement besoin de redémarrer le service.

## Challenge 15

Sur la page du tableau de bord (*dashboard*), arriverez-vous à être `root` ?

## Challenge 16

Maintenant que vous êtes `root` pouvez-vous prendre le *contrôle total du compte* (contrôler le mot de passe) ?

## Challenge 17

Vous êtes `root` en lecture seule (*read-only*), arriverez-vous à passer *full* `admin` (vous authentifiez en tant qu'`admin`) ?
