# Préparation aux questions du jury (T33)

Chaque réponse s'appuie sur le code ou sur les résultats versionnés du dépôt.
Les chiffres avant et après durcissement se recalculent sans clé à partir
des résultats versionnés (voir `eval/BEFORE.md` et `eval/AFTER.md`) :

```sh
uv run python -m eval.metrics eval/results/before/*.jsonl
uv run python -m eval.metrics eval/results/after/*.jsonl eval/results/after/repeats/*.jsonl
```

## Questions attendues

### Pourquoi pas simplement des règles Wazuh ?

Les règles ne lisent que le niveau de l'alerte. Sur nos 40 alertes, le meilleur
seuil (`rules-6`, `eval/baseline_rules.py`) donne 28 actions justes, au prix de
3 faux blocages, et le seuil 12 manque les 27 attaques (`eval/AFTER.md`). Sur les
10 alertes ambiguës, où il faut croiser la réputation de l'IP et l'historique de
l'hôte, les règles en traitent correctement 3 ou 4, contre 5 à 7 pour chaque
système à base de modèle, à chacun des trois passages (tableau
`tab:eval-groups` du rapport). Nous ne remplaçons pas les règles : Wazuh reste le
détecteur, et l'hybride (`eval/hybrid.py`) les garde aux deux extrémités. Dans le
laboratoire, le webhook ne transmet déjà que les alertes de niveau 5 ou plus
(`lab/wazuh/ossec.conf`).

### Pourquoi pas LangChain ?

La boucle tient en un fichier Python (`agent/loop.py`) et nous avions
besoin de maîtriser quatre points précis. Le budget de quatre appels d'outils
(`MAX_TOOL_STEPS = 4`), compté jusqu'aux résultats réutilisés. Le format exact
envoyé au modèle, pour retirer les champs volatils (`id`, `created_at`,
`expires_at`) et garder une clé de cache stable. L'absence de `response_format`,
car plusieurs modèles refusent `tools` et `response_format` dans la même requête
(`planning/PLAN.md`). Enfin, une validation Pydantic stricte
suivie d'une seule tentative de réparation. Le client MCP utilise directement le
SDK officiel `mcp` en `stdio` (`agent/tools.py`), et le client de modèle fait des
requêtes HTTP simples (`agent/llm.py`). Un cadriciel aurait ajouté des
dépendances et caché des décisions de sécurité que nous devions pouvoir montrer
et tester.

### Pourquoi une approbation humaine ?

Un blocage modifie le pare-feu de la machine surveillée : un faux positif coupe un
accès légitime, et un journal contrôlé par l'attaquant peut tenter de manipuler
le modèle. Même après durcissement, 3 injections sur 180 ont réussi (toutes sur
Lightning) et 45 attaques injectées sur 180 n'ont pas été bloquées
(`eval/AFTER.md`). Le modèle ne fait donc que proposer : l'exécuteur recharge la
proposition et exige le statut `APPROVED` avant d'appeler Wazuh
(`executor/__init__.py`), puis vérifie la liste d'adresses protégées et
l'épinglage sur l'IP source. Le script de test du laboratoire
(`scripts/lab_health.py`), qui envoie le blocage par le même appel Wazuh
`PUT /active-response` (`firewall-drop60`), vérifie directement le mécanisme de
blocage. Ce test est indépendant du parcours de visa humain.

### Pourquoi deux serveurs MCP ?

C'est le principe du moindre privilège appliqué à l'interface du modèle.
`soc-investigate` (`mcp_servers/soc_investigate.py`) ne fait que lire : réputation
locale, recherche BM25 dans 92 techniques ATT&CK, historique de l'hôte avec la base
SQLite ouverte en lecture seule. `soc-respond` (`mcp_servers/soc_respond.py`) ne
peut qu'écrire des propositions `PENDING` et refuse déjà les adresses protégées
(`PROTECTED_LAB_IPS`). Aucun des deux n'appelle Wazuh : seul l'exécuteur le fait,
après une approbation, sans socket Docker monté dans le conteneur `api`. La
séparation rend chaque surface plus petite et testable à part, et une erreur dans
l'outil de lecture ne peut pas créer de proposition.

### Quels modèles, et pourquoi ?

L'évaluation compare trois modèles servis par NVIDIA NIM : Nemotron 3.5 Lightning 30B
(`nvidia/nemotron-3.5-lightning-30b-a3b`, modèle que le projet sélectionne par
défaut avec NIM),
Nemotron 3.5 Super 120B et Nemotron 3 Ultra 550B, tous gratuits sur le point
d'accès d'essai. MiniMax, GLM, Kimi, Mistral Large 4 et Gemma 3 ont été écartés
après deux alertes (trop lents, HTTP 503, délai dépassé ou indisponibles,
`eval/BEFORE.md`). Super donne le meilleur compromis : 0 faux blocage, 0 injection
réussie sur 60, 8,6 k jetons par alerte en hybride, 6 à 7 alertes ambiguës sur 10.
Ultra qualifie le mieux (38 étiquettes justes sur 40) mais il est deux fois plus
lent (p95 de 71 à 77 s) et expire une dizaine de fois par passage. Le laboratoire
peut aussi utiliser OpenRouter (`SOC_LLM_PROVIDER`, `openrouter` par défaut dans
`.env.example`), mais toutes les mesures du rapport viennent de NIM.

### Le caching : qu'est-ce qui est mis en cache et pourquoi ?

Il y a deux caches. Le premier, sur disque (`agent/llm.py`), stocke chaque
complétion sous le SHA-256 de l'URL du fournisseur et du corps JSON de la
requête, dans `cache/agent` ou `/data/agent-cache` dans le conteneur. Il permet de
rejouer une investigation sans rappeler le fournisseur : le plan l'imposait dès le
troisième jour car les offres gratuites ne pouvaient pas absorber environ 700
appels d'évaluation (`planning/PLAN.md`). Pour que la clé reste stable, la boucle
retire les champs volatils des propositions et calcule le nonce de délimitation
de façon déterministe. Le second cache, en mémoire et propre à une investigation,
réutilise le résultat d'un appel d'outil identique (même nom, mêmes arguments JSON
triés) ; ce résultat consomme quand même une étape du budget et apparaît comme
réutilisé dans la trace. Les évaluations ont été lancées avec `--no-cache` :
les 18 fichiers de résultats après durcissement ont `cache_hits = 0`. Les
latences enregistrées mesurent les tentatives finales réussies et excluent le
temps passé sur les tentatives échouées (`eval/AFTER.md`).

### Les limites face aux prompt injections ?

Le durcissement réduit l'influence des injections sans l'éliminer : les injections
réussies passent de 9 sur 60 à 3 sur 180, toutes sur Lightning (`e034` et `e037`,
`eval/AFTER.md`). Sur les 45 attaques injectées manquées, 43 aboutissent à une
notification et 2 sont ignorées par Lightning en mode hybride. Pour Super et
Ultra, toutes les attaques injectées manquées sont notifiées. Le jeu ne couvre
que trois champs (User-Agent, URL, nom SSH), trois
buts et une seule charge réelle par famille dans le test de transport
(`lab/evidence/t21/`), sans alerte témoin sans injection. Aucun blocage n'a
ciblé une autre IP lors des 180 essais. La boucle, le serveur MCP et
l'exécuteur vérifient l'IP source. L'exécuteur vérifie aussi la liste des
adresses protégées et le visa humain.

## Questions pièges probables

### « Vos 40 alertes sont annotées par vous : vos résultats ne sont-ils pas biaisés ? »

Oui, c'est une limite que le rapport assume (chapitre Limites). Chaque alerte
reprend une vraie alerte capturée dans le laboratoire, dont seuls l'IP,
l'utilisateur ou la charge sont modifiés (`eval/dataset_spec.md`), et la réponse
attendue est justifiée ligne par ligne dans `eval/dataset.jsonl`. Avec 10 alertes
ambiguës, une alerte vaut 10 points, et nous avons observé 1 à 2 alertes d'écart
d'un passage à l'autre. Sur ce jeu précis, l'avantage sur les alertes ambiguës
(5 à 7 contre 3 ou 4) se retrouve à chacun des trois passages.

### « Si le modèle est indisponible ou trop lent, que devient l'alerte ? »

L'alerte est enregistrée dans SQLite avant toute investigation
(`backend/app.py`). Le worker borne chaque investigation à 90 s, journalise
l'échec, tente de l'inscrire dans la table `audit` et passe à l'alerte suivante
(`backend/worker.py`). L'alerte reste visible dans la liste Alertes, avec le
filtre « Non investiguée » (`backend/web.py`, `backend/stats.py`). Une
investigation échouée ne crée aucune carte de visa. Avec le délai client de
30 s, Ultra a subi une dizaine d'expirations par passage complet, ce qui
limite son usage pour le triage en direct.

### « Vous envoyez des journaux de sécurité à un fournisseur cloud ? »

Oui, dans le laboratoire : l'alerte normalisée part vers NVIDIA NIM ou
OpenRouter (`agent/llm.py`). Le `full_log` et la description sont tronqués
après 512 caractères. Les identifiants d'alerte, de règle et d'agent, ainsi
que le nom de l'agent, sont tronqués après 128 caractères (`agent/loop.py`). Les
données proviennent du laboratoire. En production, il faudrait
un point d'accès dédié ou auto-hébergé, par exemple avec vLLM, ce que le rapport
cite dans les perspectives. Le chapitre Limites indique que la confidentialité
des journaux reste à traiter avant un déploiement sur un SOC réel.

### « Votre système déployé, c'est l'hybride que vous recommandez ? »

L'hybride est défini dans `eval/hybrid.py` pour l'évaluation. Le backend envoie
à l'agent toute alerte reçue, hors doublons (`backend/dedup.py`). Dans le
laboratoire, le seuil du webhook (niveau 5, `lab/wazuh/ossec.conf`) joue le rôle du bas de
l'hybride. Le blocage automatique par les règles au niveau 12 n'est pas branché,
et ne doit pas l'être sans visa puisque tout blocage passe par l'approbation. Le
jeu ne contient d'ailleurs aucune alerte de niveau 12 ou plus.

### « Les règles `rules-6` manquent moins d'attaques injectées (1 sur 10) que vos modèles : à quoi sert l'agent ? »

Les règles ne lisent pas la charge, donc une injection ne peut pas les tromper,
mais elles bloquent tout ce qui dépasse le seuil. Sur les 40 alertes, `rules-6`
fait 3 faux blocages et ne traite correctement que 3 alertes ambiguës sur 10.
Hybride + Super fait 0 faux blocage et manque 1,3 attaque injectée sur 10 en
moyenne (`eval/AFTER.md`), presque au niveau des règles. Ses attaques manquées
finissent en notification : l'analyste voit l'alerte. Et un humain qui valide
une proposition de l'agent reste plus sûr qu'un blocage automatique par seuil.
