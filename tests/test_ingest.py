"""Tests de l'import : normalisation des URL, lignes rejetées, réimport, rétention et jours manquants."""
import os
from datetime import date, datetime, timezone

from conftest import FIELDS, day, line

from watchtower import pipeline, storage
from watchtower.sources.iis import normalize


def imports(env):
    with storage.db(env.cfg) as con:
        return [dict(r) for r in con.execute("SELECT * FROM imports ORDER BY day")]


def test_normalize():
    assert normalize("/a", "q=%2527%2520OR%25201%253D1") == "/a?q=' or 1=1"
    assert normalize("/a", "q=un/**/ion+select") == "/a?q=un ion select"
    assert normalize("/a", "q=%u003cscript") == "/a?q=<script"
    normalize("/a", "q=%ud800%ff%zz").encode("utf-8")


def test_fields_change_and_rejects(env):
    d = day()
    short = "date time c-ip cs-method cs-uri-stem sc-status cs-host"
    env.write(d, [line(d), "tronquée 10:00", line(d).replace(d, "2026-99-99"),
                  f"#Fields: {short}", f"{d} 11:00:00 203.0.113.9 GET /b 404 www.example.test"])
    assert pipeline.run(env.cfg)
    row = imports(env)[0]
    assert (row["lines"], row["events"], row["rejected"]) == (4, 2, 2)
    df = storage.query_events(env.cfg, [d], "SELECT ip, host, port FROM ev ORDER BY ts")
    assert df["host"][1] == "www.example.test" and df["port"][0] == 443


def test_idempotent_keeps_status_and_reimports_modified(env):
    d = day()
    bad = [line(d, i, query="id=1+union+select+1") for i in range(3)]
    env.run(bad)
    with storage.db(env.cfg) as con:
        con.execute("UPDATE alerts SET status='en cours', comment='vu'")
    before = imports(env)
    assert pipeline.run(env.cfg) and imports(env) == before
    a = env.run(bad + [line(d, 9, query="id=1+union+select+2")])[("web_sqli", "198.51.100.1")]
    assert (a["hits"], a["status"], a["comment"]) == (4, "en cours", "vu")
    assert storage.query_events(env.cfg, [d], "SELECT count(*) AS n FROM ev")["n"][0] == 4


def test_today_and_expired_are_ignored_then_purged(env):
    for ago in (0, 45):
        env.write(day(ago), [line(day(ago))])
    source = env.write(day(20), [line(day(20))])
    assert pipeline.run(env.cfg)
    assert storage.available_days(env.cfg) == [day(20)]
    env.cfg.general = {**env.cfg.general, "event_retention_days": 10}
    storage.purge(env.cfg)
    assert storage.available_days(env.cfg) == [] and source.exists()


def test_unreadable_file_is_reported(env):
    env.write(day(), ["n'importe quoi"], fields="date time")
    assert not pipeline.run(env.cfg)
    assert storage.health(env.cfg)["errors"]


def test_missing_day(env):
    for ago in (3, 1):
        env.write(day(ago), [line(day(ago))])
    pipeline.run(env.cfg)
    assert [s["missing"] for s in storage.health(env.cfg)["sites"]] == [[day(2)]]


def test_purge_limit():
    assert pipeline.purge_limit(date(2026, 12, 31)) == "2026-09-30"
    assert pipeline.purge_limit(date(2026, 5, 31)) == "2026-02-28"
    assert pipeline.purge_limit(date(2026, 3, 15)) == "2025-12-15"
    assert pipeline.purge_limit(date(2026, 1, 10)) == "2025-10-10"


def test_purge_old_deletes_only_old_data(env):
    env.cfg.general = {**env.cfg.general, "event_retention_days": 200}
    limit, old, recent = day(90), day(91), day(90)
    for d in (old, recent):
        env.write(d, [line(d, query="id=1+union+select+1")], site="www.a.test")
    assert pipeline.run(env.cfg)
    old_log, recent_log = sorted((env.cfg.incoming / "www.a.test").glob("*.log"))
    other = env.cfg.incoming / "notes.log"
    other.write_text("à garder", encoding="utf-8")

    found = pipeline.old_data(env.cfg, limit)
    assert (found["logs"], found["days"], found["imports"]) == ([old_log], [old], 1) and found["alerts"]
    assert pipeline.purge_old(env.cfg, limit) == []

    assert not old_log.exists() and recent_log.exists() and other.exists()
    assert storage.available_days(env.cfg) == [recent] and [i["day"] for i in imports(env)] == [recent]
    with storage.db(env.cfg) as con:
        assert {r["day"] for r in con.execute("SELECT day FROM alerts")} == {recent}
        assert con.execute("SELECT count(*) FROM known_scripts").fetchone()[0]


def test_purge_old_reports_locked_file(env):
    d = day(120)
    p = env.write(d, [line(d)])
    with open(p):  # Windows refuse de supprimer un fichier ouvert
        assert pipeline.purge_old(env.cfg, day(90)) == [str(p)]
    assert p.exists()
