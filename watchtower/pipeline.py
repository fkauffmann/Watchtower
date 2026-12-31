"""Analyse quotidienne : import, détection, purge.

Seuls les jours UTC terminés sont traités. Un fichier déjà importé n'est relu que s'il a changé, ou sur demande (reprocess)."""
import hashlib
import logging
import msvcrt
import shutil
from contextlib import contextmanager
from datetime import date, datetime, timezone

from . import storage
from .detection import behavior, scoring, signatures
from .detection.engine import SCRIPT_RE, open_context
from .sources import iis

log = logging.getLogger("watchtower")
PURGE_MONTHS = 3


@contextmanager
def lock(cfg):
    """Empêche deux analyses simultanées ; libéré par Windows même après un arrêt brutal."""
    cfg.data.mkdir(parents=True, exist_ok=True)
    with open(cfg.data / "run.lock", "a+") as f:
        f.seek(0)
        try:
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise SystemExit("Une analyse est déjà en cours.")
        try:
            yield
        finally:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)


def pending(cfg, force_day=None):
    """Fichiers à importer : jours UTC terminés, dans la rétention, nouveaux ou modifiés."""
    today, start = datetime.now(timezone.utc).date().isoformat(), storage.retention_start(cfg)
    with storage.db(cfg) as con:
        done = {r["file"]: (r["size"], r["mtime"])
                for r in con.execute("SELECT * FROM imports WHERE status='ok'")}
    found = []
    for path in cfg.incoming.rglob("*.log"):
        day = iis.file_day(path)
        if not day or not start <= day < today:
            continue
        name, stat = path.relative_to(cfg.incoming).as_posix(), path.stat()
        if day == force_day or done.get(name) != (stat.st_size, stat.st_mtime_ns):
            found.append((day, name, path, stat))
    return sorted(found, key=lambda x: x[:2])


def parquet_path(cfg, day, name):
    """Fichier Parquet d'un log ; le nom est haché pour distinguer les fichiers homonymes des sites."""
    return cfg.events / f"day={day}" / f"{hashlib.sha1(name.encode()).hexdigest()[:12]}.parquet"


def forget_moved(cfg, name, path, stat):
    """Si ce fichier était déjà importé sous un autre nom, supprime l'ancien import pour éviter les doublons."""
    with storage.db(cfg) as con:
        for old in con.execute("SELECT * FROM imports WHERE size=? AND mtime=? AND file<>?",
                               (stat.st_size, stat.st_mtime_ns, name)).fetchall():
            if old["file"].rpartition("/")[2] == path.name and not (cfg.incoming / old["file"]).exists():
                storage.move_file(cfg, con, old, name, parquet_path(cfg, old["day"], old["file"]))
                log.info("%s : déplacé vers %s", old["file"], name)


def import_file(cfg, day, name, path, stat) -> bool:
    """Importe un log et enregistre le résultat, même en échec. Retourne True en cas de succès."""
    target, site = parquet_path(cfg, day, name), storage.site_of(name)
    forget_moved(cfg, name, path, stat)
    try:
        res, status, error = iis.convert(path, target, site), "ok", None
        if not res["events"]:
            status, error = "erreur", "Aucun événement lisible"
    except Exception as e:
        log.exception("Import impossible : %s", name)
        res, status, error = {"lines": 0, "events": 0, "rejected": 0}, "erreur", f"{type(e).__name__}: {e}"
    with storage.db(cfg) as con:
        con.execute("INSERT OR REPLACE INTO imports(file, day, size, mtime, lines, events, rejected, "
                    "status, error, finished_at, site) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (name, day, stat.st_size, stat.st_mtime_ns, res["lines"], res["events"], res["rejected"],
                     status, error, storage.now(), site))
    log.info("%s : %s, %d événements, %d rejets", name, status, res["events"], res["rejected"])
    return status == "ok"


def detect(cfg, day):
    """Analyse un jour : scripts nouveaux, règles, corrélation, puis enregistrement des alertes."""
    files = storage.day_files(cfg, [day])
    if not files:
        return
    scripts = storage.query_events(cfg, [day], f"""
        SELECT DISTINCT site, regexp_extract(lower(path), '{SCRIPT_RE}', 1) AS p FROM ev
        WHERE status BETWEEN 200 AND 299""")
    with storage.db(cfg) as con:
        con.executemany("INSERT INTO known_scripts VALUES(?,?) ON CONFLICT(path) DO UPDATE "
                        "SET first_seen=min(first_seen, excluded.first_seen)", [(s + p, day) for s, p in zip(scripts["site"], scripts["p"]) if p])
        new = [r["path"] for r in con.execute("SELECT path FROM known_scripts WHERE first_seen=?", (day,))]
        history_days = {r["site"]: r["n"] for r in con.execute(
            "SELECT site, count(DISTINCT day) AS n FROM imports WHERE status='ok' AND day<? GROUP BY site", (day,))}
        exceptions = storage.active_exceptions(con)
    history = storage.day_files(cfg, [d for d in storage.available_days(cfg) if d < day])
    ctx = open_context(cfg, day, files, exceptions, new, history_days, history)
    try:
        alerts = scoring.correlate(signatures.run(ctx) + behavior.run(ctx))
    finally:
        ctx.con.close()
    with storage.db(cfg) as con:
        storage.save_alerts(con, day, alerts)
    log.info("%s : %d alertes", day, len(alerts))


def run(cfg, force_day=None) -> bool:
    """Retourne False si au moins un import a échoué."""
    ok, days = True, set()
    if not cfg.incoming.is_dir():
        raise SystemExit(f"Répertoire introuvable : {cfg.incoming}")
    for site in cfg.sites:
        if not (cfg.incoming / site).is_dir():
            log.warning("Site configuré sans dossier correspondant : %s", site)
    for day, name, path, stat in pending(cfg, force_day):
        if import_file(cfg, day, name, path, stat):
            days.add(day)
        else:
            ok = False
    if force_day and storage.day_files(cfg, [force_day]):
        days.add(force_day)
    for day in sorted(days):
        detect(cfg, day)
    for day in storage.purge(cfg):
        log.info("%s : événements purgés", day)
    return ok


def purge_limit(today=None) -> str:
    """Premier jour conservé par purge_old : le même jour, PURGE_MONTHS mois plus tôt (ou la fin de ce mois)."""
    today = today or datetime.now(timezone.utc).date()
    months = today.year * 12 + today.month - 1 - PURGE_MONTHS
    year, month = months // 12, months % 12 + 1
    following = date(year + month // 12, month % 12 + 1, 1)
    last_day = (following - date(year, month, 1)).days
    return date(year, month, min(today.day, last_day)).isoformat()


def old_data(cfg, limit) -> dict:
    """Ce que purge_old supprimerait : logs IIS (datés par leur nom), jours d'événements, alertes et imports."""
    logs = [p for p in cfg.incoming.rglob("*.log") if (day := iis.file_day(p)) and day < limit]
    with storage.db(cfg) as con:
        alerts, imports = (con.execute(f"SELECT count(*) FROM {table} WHERE day < ?", (limit,)).fetchone()[0]
                           for table in ("alerts", "imports"))
    return {"logs": sorted(logs), "size": sum(p.stat().st_size for p in logs),
            "days": [d for d in storage.available_days(cfg) if d < limit], "alerts": alerts, "imports": imports}


def purge_old(cfg, limit) -> list[str]:
    """Supprime définitivement les données antérieures à `limit`, LOGS IIS SOURCES COMPRIS.

    À appeler sous lock(). Lancée uniquement à la demande, depuis la page Santé. Les scripts connus sont
    conservés : les oublier ferait réapparaître des alertes « Script jamais vu ».
    Retourne les fichiers ou dossiers impossibles à supprimer.
    """
    old, failed = old_data(cfg, limit), []
    targets = [(p, p.unlink) for p in old["logs"]]
    targets += [(p, lambda p=p: shutil.rmtree(p)) for p in (cfg.events / f"day={d}" for d in old["days"])]
    for path, delete in targets:
        try:
            delete()
        except OSError as e:
            log.warning("Suppression impossible : %s (%s)", path, e)
            failed.append(str(path))
    with storage.db(cfg) as con:
        for table in ("alerts", "imports"):
            con.execute(f"DELETE FROM {table} WHERE day < ?", (limit,))
    log.info("Purge avant le %s : %d logs IIS, %d jours d'événements, %d alertes, %d imports, %d échecs", limit,
             len(old["logs"]), len(old["days"]), old["alerts"], old["imports"], len(failed))
    return failed
