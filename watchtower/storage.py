"""SQLite (alertes, imports, exceptions) et accès DuckDB aux événements Parquet.

Les événements sont rangés dans data/events/day=AAAA-MM-JJ/, un fichier Parquet par log source.
Toutes les dates stockées sont en UTC, sauf l'expiration des exceptions, comparée à la date locale."""
import json
import shutil
import sqlite3
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone

import duckdb

STATUSES = ["nouvelle", "en cours", "résolue", "faux positif"]
SEVERITIES = {1: "Basse", 2: "Moyenne", 3: "Haute", 4: "Critique"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS imports(
  file TEXT PRIMARY KEY, day TEXT NOT NULL, size INTEGER, mtime INTEGER,
  lines INTEGER, events INTEGER, rejected INTEGER,
  status TEXT NOT NULL, error TEXT, finished_at TEXT NOT NULL, site TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY, day TEXT NOT NULL, rule TEXT NOT NULL, family TEXT NOT NULL,
  actor TEXT NOT NULL, actor_type TEXT NOT NULL, severity INTEGER NOT NULL,
  title TEXT NOT NULL, explanation TEXT NOT NULL, hits INTEGER, successes INTEGER,
  first_seen TEXT, last_seen TEXT, samples TEXT,
  status TEXT NOT NULL DEFAULT 'nouvelle', comment TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL, sites TEXT NOT NULL DEFAULT '[]',
  UNIQUE(day, rule, actor));
CREATE TABLE IF NOT EXISTS exceptions(
  id INTEGER PRIMARY KEY, rule TEXT, ip TEXT, path TEXT,
  reason TEXT NOT NULL, expires TEXT, created_at TEXT NOT NULL, site TEXT);
-- path = site + chemin du script
CREATE TABLE IF NOT EXISTS known_scripts(path TEXT PRIMARY KEY, first_seen TEXT NOT NULL);
"""


# Colonnes ajoutées après la V1 (bases existantes).
ADDED = {"imports": "site TEXT NOT NULL DEFAULT ''", "alerts": "sites TEXT NOT NULL DEFAULT '[]'",
         "exceptions": "site TEXT"}


def site_of(name: str) -> str:
    """Site d'un fichier : chemin de son dossier relatif à `incoming`."""
    return name.rpartition("/")[0]


def migrate(con):
    """Ajoute les colonnes manquantes aux bases créées par une version antérieure."""
    for table, column in ADDED.items():
        if column.split()[0] not in {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}:
            con.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
            if table == "imports":
                con.executemany("UPDATE imports SET site=? WHERE file=?",
                                [(site_of(r["file"]), r["file"]) for r in con.execute("SELECT file FROM imports").fetchall()])


def now() -> str:
    """Heure UTC actuelle, au format stocké en base."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


@contextmanager
def db(cfg):
    """Connexion SQLite : commit si tout va bien, rollback sinon, puis fermeture."""
    cfg.data.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(cfg.db, timeout=30)
    con.row_factory = sqlite3.Row
    try:
        con.executescript(SCHEMA)
        with con:
            migrate(con)
            yield con
    finally:
        con.close()


def day_files(cfg, days=None) -> list[str]:
    """Fichiers Parquet des jours demandés ; None = tous les jours."""
    dirs = [cfg.events / f"day={d}" for d in days] if days is not None else cfg.events.glob("day=*")
    return sorted(str(f) for d in dirs for f in d.glob("*.parquet"))


def available_days(cfg) -> list[str]:
    """Jours ayant des événements, du plus ancien au plus récent."""
    return sorted(p.name[4:] for p in cfg.events.glob("day=*") if any(p.glob("*.parquet")))


def query_events(cfg, days, sql, params=()):
    """Exécute `sql` (table `ev`) sur les jours demandés ; None s'il n'y a pas de données."""
    files = day_files(cfg, days)
    if not files:
        return None
    with duckdb.connect() as con:
        con.read_parquet(files, union_by_name=True).create_view("ev")
        return con.execute(sql, list(params)).df()


def save_alerts(con, day, alerts):
    """Remplace les alertes du jour en conservant statut et commentaire."""
    keep = {(a["rule"], a["actor"]) for a in alerts}
    for r in con.execute(
            "SELECT id, rule, actor FROM alerts WHERE day=? AND status='nouvelle' AND comment=''", (day,)).fetchall():
        if (r["rule"], r["actor"]) not in keep:
            con.execute("DELETE FROM alerts WHERE id=?", (r["id"],))
    con.executemany(
        """INSERT INTO alerts(day, rule, family, actor, actor_type, severity, title, explanation,
                              hits, successes, first_seen, last_seen, samples, sites, updated_at)
           VALUES(:day,:rule,:family,:actor,:actor_type,:severity,:title,:explanation,
                  :hits,:successes,:first_seen,:last_seen,:samples,:sites,:updated_at)
           ON CONFLICT(day, rule, actor) DO UPDATE SET
             family=excluded.family, actor_type=excluded.actor_type, severity=excluded.severity,
             title=excluded.title, explanation=excluded.explanation, hits=excluded.hits,
             successes=excluded.successes, first_seen=excluded.first_seen,
             last_seen=excluded.last_seen, samples=excluded.samples, sites=excluded.sites, updated_at=excluded.updated_at""",
        [{**a, "day": day, "updated_at": now(),
          "samples": json.dumps(a["samples"], ensure_ascii=False),
          "sites": json.dumps(a["sites"], ensure_ascii=False)} for a in alerts])


def add_exception(con, rule, ip, path, reason, expires, site=None):
    """`site` None = tous les sites."""
    rule, ip, path = ((v or "").strip() or None for v in (rule, ip, path))
    if not (rule or ip or path):
        raise ValueError("Une exception doit préciser au moins une règle, une IP ou une URL.")
    if not reason.strip():
        raise ValueError("Le motif est obligatoire.")
    con.execute("INSERT INTO exceptions(rule, ip, path, reason, expires, created_at, site) VALUES(?,?,?,?,?,?,?)",
                (rule, ip, path.lower() if path else None, reason.strip(), expires, now(), site))


def active_exceptions(con):
    """Exceptions sans date d'expiration ou pas encore expirées."""
    return con.execute("SELECT * FROM exceptions WHERE expires IS NULL OR expires >= ?",
                       (date.today().isoformat(),)).fetchall()


def retention_start(cfg) -> str:
    """Premier jour conservé."""
    today = datetime.now(timezone.utc).date()
    return (today - timedelta(days=cfg.general["event_retention_days"])).isoformat()


def purge(cfg):
    """Supprime les données expirées de Watchtower. Ne touche jamais aux logs sources."""
    limit = retention_start(cfg)
    old = [d for d in available_days(cfg) if d < limit]
    for d in old:
        shutil.rmtree(cfg.events / f"day={d}")
    alert_limit = (datetime.now(timezone.utc).date()
                   - timedelta(days=cfg.general["alert_retention_days"])).isoformat()
    with db(cfg) as con:
        con.execute("UPDATE alerts SET samples='[]' WHERE day < ?", (limit,))
        con.execute("DELETE FROM alerts WHERE day < ?", (alert_limit,))
    return old


def move_file(cfg, con, old, new, parquet):
    """Oublie l'import `old`, dont la source a été déplacée ou renommée en `new`.

    Les scripts connus et le suivi des alertes sont rattachés au nouveau site.
    """
    before, after = site_of(old["file"]), site_of(new)
    parquet.unlink(missing_ok=True)
    con.execute("DELETE FROM imports WHERE file=?", (old["file"],))
    if before == after:
        return
    start, prefix = len(before) + 1, before + "/"
    con.execute("UPDATE OR IGNORE alerts SET actor=? || substr(actor, ?) WHERE day=? AND actor_type='Script' "
                "AND substr(actor, 1, ?)=?", (after, start, old["day"], start, prefix))
    con.execute("INSERT INTO known_scripts SELECT ? || substr(path, ?), first_seen FROM known_scripts "
                "WHERE substr(path, 1, ?)=? ON CONFLICT(path) DO UPDATE SET first_seen=min(first_seen, excluded.first_seen)",
                (after, start, start, prefix))
    if not con.execute("SELECT 1 FROM imports WHERE site=?", (before,)).fetchone():
        con.execute("DELETE FROM known_scripts WHERE substr(path, 1, ?)=?", (start, prefix))


def health(cfg) -> dict:
    """État de la collecte par site : jours manquants et volumes anormalement bas depuis le premier import conservé."""
    with db(cfg) as con:
        rows = con.execute("SELECT site, day, sum(events) AS n FROM imports WHERE status='ok' AND day>=? "
                           "GROUP BY site, day", (retention_start(cfg),)).fetchall()
        errors = [dict(r) for r in con.execute("SELECT file, error FROM imports WHERE status='erreur'")]
    by_site = {}
    for r in rows:
        by_site.setdefault(r["site"], {})[r["day"]] = r["n"]
    yesterday, sites = datetime.now(timezone.utc).date() - timedelta(days=1), []
    for site, counts in sorted(by_site.items()):
        first = date.fromisoformat(min(counts))
        expected = [(first + timedelta(days=i)).isoformat() for i in range((yesterday - first).days + 1)]
        median = sorted(counts.values())[len(counts) // 2]
        sites.append({"site": site, "last": max(counts), "events": sum(counts.values()),
                      "missing": [d for d in expected if d not in counts],
                      "low": sorted(d for d, n in counts.items() if len(counts) >= 3 and n < 0.3 * median)})
    return {"sites": sites, "errors": errors,
            "ok": not errors and not any(s["missing"] or s["low"] for s in sites)}
