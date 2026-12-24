# Watchtower

Mini SIEM local : analyse quotidienne des logs IIS, détection de menaces, dashboard Streamlit.

<img src="README.png">

## Installation
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Utilisation
```powershell
.\.venv\Scripts\python.exe -m watchtower run                    # importe et analyse les nouveaux jours
.\.venv\Scripts\python.exe -m watchtower reprocess 2026-12-23   # réanalyse un jour
.\.venv\Scripts\python.exe -m watchtower purge                  # supprime les données expirées
powershell -ExecutionPolicy Bypass -File scripts\start_dashboard.ps1   # http://127.0.0.1:8501
powershell -ExecutionPolicy Bypass -File scripts\register_task.ps1 -At 06:00
.\.venv\Scripts\python.exe -m pytest tests
```
Seuls les jours UTC terminés sont analysés. Journal : `data\watchtower.log`.

## Sites
Un dossier par site sous le répertoire `incoming` de `config.toml` (IIS donne les mêmes noms de fichiers à tous les sites) :
```
logs/iis/www.site-a.lu/u_ex261223.log
logs/iis/www.site-b.lu/u_ex261223.log
```
- Ajouter un site : créer son dossier. Ses 7 premiers jours servent d'apprentissage.
- Réglages propres à un site : section `[sites."nom-du-dossier"]` de `config.toml`.
- Renommer un dossier : les données suivent au prochain `run`, si les fichiers gardent leur date.
- Une IP qui vise plusieurs sites donne une seule alerte, avec la liste des sites.

## Réglages
- `config.toml` : chemins, seuils, URL de login, dossiers d'upload, rétention.
- `rules/iis_signatures.yaml` : signatures. Après une modification, lancer `reprocess`.

## Limites
- IIS ne journalise pas le corps des POST : une injection dans un formulaire est invisible.
- Si un même dossier contient plusieurs sites, le champ `cs-host` est nécessaire pour les distinguer.
- Une réponse 2xx ne prouve pas qu'une attaque a réussi : la page peut ignorer le paramètre.
- Watchtower ne supprime jamais les logs sources ; leur rétention est à gérer séparément (RGPD).

## Evolutions à venir

### Ajouter une source (logs Windows)
Écrire un parseur dans `watchtower/sources/` et ses règles dans `watchtower/detection/`.
Les alertes, le suivi et le dashboard sont communs.
