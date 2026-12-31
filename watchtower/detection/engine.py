"""Regroupement des événements suspects en alertes (une par règle, acteur et jour).

open_context() prépare une base DuckDB en mémoire pour le jour analysé, avec ces tables et vues :
  raw           événements du jour, tels qu'importés
  ev            les mêmes, avec chemins en minuscules et colonnes script_key, is_login, login_ok, in_upload
  exc           exceptions actives
  history       événements des jours précédents encore conservés
  history_sites sites ayant déjà un historique, et s'ils sont en apprentissage
  new_scripts   scripts vus pour la première fois ce jour"""
from dataclasses import dataclass

import duckdb

# Chemin jusqu'au premier fichier exécutable, sans l'éventuel suffixe (/app/x.aspx/info -> /app/x.aspx).
SCRIPT_RE = r"^(.*?\.(aspx|ashx|asmx|asp|asax|svc|cshtml|php|phtml|jsp|jspx|cfm|cgi|pl))(/|$)"
# Colonne servant d'acteur -> type affiché.
LABELS = {"ip": "IP", "username": "Compte", "script_key": "Script"}


@dataclass
class Context:
    """Tout ce dont une règle a besoin pour analyser un jour."""

    con: duckdb.DuckDBPyConnection
    cfg: object
    day: str
    has_exceptions: bool


def _lit(value) -> str:
    """Littéral texte SQL, apostrophes échappées."""
    return "'" + str(value).replace("'", "''") + "'"


def _per_site(cfg, expression) -> str:
    """CASE SQL appliquant à chaque ligne les réglages de son site. `expression` : fonction (réglages) -> SQL."""
    cases = "".join(f"WHEN {_lit(s)} THEN {expression(cfg.site(s))} " for s in cfg.sites)
    default = expression(cfg.detection)
    return f"CASE site {cases}ELSE {default} END" if cases else default


def open_context(cfg, day, files, exceptions, new_scripts, history_days, history_files) -> Context:
    """history_days : nombre de jours importés avant celui analysé, par site."""
    con = duckdb.connect()
    con.read_parquet(files, union_by_name=True).create_view("raw")
    con.execute(f"""CREATE TABLE ev AS SELECT *, site || script AS script_key,
            {_per_site(cfg, lambda c: f"regexp_matches(path, {_lit(c['login_paths'])})")} AS is_login,
            {_per_site(cfg, lambda c: f"status IN ({', '.join(str(int(s)) for s in c['login_success_status'])})")} AS login_ok,
            coalesce({_per_site(cfg, lambda c: f"regexp_matches(script, {_lit(c['upload_paths'])})")}, false) AS in_upload
        FROM (SELECT * REPLACE (lower(path) AS path),
                     nullif(regexp_extract(lower(path), '{SCRIPT_RE}', 1), '') AS script FROM raw)""")
    con.execute("CREATE TABLE exc(rule TEXT, ip TEXT, path TEXT, site TEXT)")
    if exceptions:
        con.executemany("INSERT INTO exc VALUES (?,?,?,?)",
                        [[e["rule"], e["ip"], e["path"], e["site"]] for e in exceptions])
    # Le premier jour d'un site, tous ses scripts sont nouveaux : il n'y figure pas.
    con.execute("CREATE TABLE history_sites(site TEXT, learning BOOLEAN)")
    if history_days:
        con.executemany("INSERT INTO history_sites VALUES (?,?)",
                        [[s, n < cfg.general["learning_days"]] for s, n in history_days.items()])
    con.execute("CREATE TABLE new_scripts(script_key TEXT)")
    if new_scripts:
        con.execute("INSERT INTO new_scripts SELECT unnest(?::TEXT[])", [new_scripts])
    if history_files:
        con.read_parquet(history_files, union_by_name=True).create_view("history")
    else:
        con.execute("CREATE VIEW history AS SELECT * FROM raw WHERE false")
    return Context(con, cfg, day, bool(exceptions))


def _match(column):
    """SQL : la colonne de l'exception est vide, égale à celle de l'événement, ou un préfixe terminé par *."""
    return (f"(x.{column} IS NULL OR x.{column} = e.{column} OR (x.{column} LIKE '%*' "
            f"AND starts_with(e.{column}, x.{column}[:-2])))")


def source(ctx, rule) -> str:
    """Événements du jour sans ceux couverts par une exception. `rule` vient du code ou du YAML."""
    if not ctx.has_exceptions:
        return "ev"
    return (f"(SELECT * FROM ev e WHERE NOT EXISTS (SELECT 1 FROM exc x WHERE "
            f"(x.rule IS NULL OR x.rule = '{rule}') AND (x.site IS NULL OR x.site = e.site) "
            f"AND {_match('ip')} AND {_match('path')}))")


def collect(ctx, rule, family, title, severity, where, params=(), actor="ip", qualify=None, explain=None,
            success_raises=False):
    """Crée les alertes d'une règle.

    where   : condition SQL sur les événements suspects
    qualify : requête SQL sur `m` renvoyant (actor, metric) pour les acteurs au-delà du seuil
    explain : fonction (ligne) -> texte
    """
    q = qualify or "SELECT DISTINCT actor, NULL AS metric FROM m"
    rows = ctx.con.execute(f"""
        WITH m AS (SELECT *, {actor} AS actor FROM {source(ctx, rule)} WHERE ({where}) AND {actor} IS NOT NULL),
             q AS ({q})
        SELECT m.actor, any_value(q.metric) AS metric, count(*) AS hits,
               count(*) FILTER (status BETWEEN 200 AND 299) AS successes,
               count(DISTINCT path) AS paths, count(DISTINCT ip) AS ips,
               count(*) FILTER (method = 'POST') AS posts, list_sort(list(DISTINCT site)) AS sites,
               strftime(min(ts), '%Y-%m-%d %H:%M:%S') AS first_seen,
               strftime(max(ts), '%Y-%m-%d %H:%M:%S') AS last_seen,
               list({{'ts': strftime(ts, '%Y-%m-%d %H:%M:%S'), 'site': site, 'ip': ip, 'method': method, 'path': path,
                      'query': query, 'status': status, 'username': username, 'ua': ua}}
                    ORDER BY (status BETWEEN 200 AND 299) DESC, ts)[1:5] AS samples
        FROM m JOIN q ON q.actor = m.actor GROUP BY m.actor""", list(params)).fetchall()
    names = [d[0] for d in ctx.con.description]
    alerts = []
    for values in rows:
        r = dict(zip(names, values))
        sev = severity(r) if callable(severity) else severity
        text = explain(r) if explain else f"{r['hits']} requête(s) sur {r['paths']} URL."
        if success_raises:
            if r["successes"]:
                sev += 1
                text += f" Le serveur a répondu 2xx à {r['successes']} d'entre elles."
            else:
                text += " Aucune réponse 2xx."
        alerts.append({"rule": rule, "family": family, "title": title, "actor": r["actor"],
                       "actor_type": LABELS[actor], "severity": min(sev, 4), "explanation": text,
                       "hits": r["hits"], "successes": r["successes"], "first_seen": r["first_seen"],
                       "last_seen": r["last_seen"], "samples": r["samples"], "sites": r["sites"]})
    return alerts
