"""Tests multisites : séparation des sites, réglages propres, dossiers renommés et migration de la V1."""
import json
import sqlite3

from conftest import day, line

from watchtower import pipeline, storage

D, A, B, IP = day(), "www.a.test", "www.b.test", "198.51.100.1"


def sites(alert):
    return json.loads(alert["sites"])


def run(env, by_site, d=D):
    for site, lines in by_site.items():
        env.write(d, lines, site=site)
    assert pipeline.run(env.cfg)
    return env.alerts()


def count(env, where="true"):
    return storage.query_events(env.cfg, storage.available_days(env.cfg), f"SELECT count(*) AS n FROM ev WHERE {where}")["n"][0]


def learned(env, site, path="/default.aspx"):
    for ago in range(9, 1, -1):
        env.write(day(ago), [line(day(ago), path=path)], site=site)


def test_same_file_name_and_same_last_folder(env):
    run(env, {"srv1/W3SVC1": [line(D)], "srv2/W3SVC1": [line(D), line(D, 1)]})
    assert count(env, "site = 'srv1/W3SVC1'") == 1 and count(env, "site = 'srv2/W3SVC1'") == 2


def test_one_alert_lists_sites(env):
    attack = [line(D, query="id=1+union+select+1")]
    alerts = run(env, {A: attack, B: attack})
    assert list(alerts) == [("web_sqli", IP)] and sites(alerts[("web_sqli", IP)]) == [A, B]
    assert {s["site"] for s in json.loads(alerts[("web_sqli", IP)]["samples"])} == {A, B}


def test_scan_spread_over_sites(env):
    alerts = run(env, {s: [line(D, i, path=f"/{s}{i}", status=404) for i in range(12)] for s in (A, B)})
    assert sites(alerts[("scan_404", IP)]) == [A, B]


def test_script_known_on_one_site_is_new_on_the_other(env):
    learned(env, A, "/upload.aspx")
    learned(env, B)
    alerts = run(env, {A: [line(D, path="/upload.aspx")], B: [line(D, path="/upload.aspx")]})
    assert [(k, a["severity"]) for k, a in alerts.items()] == [(("shell_new_script", f"{B}/upload.aspx"), 2)]


def test_site_added_later_is_learning(env):
    learned(env, A)
    first = [line(day(1), path=f"/p{i}.aspx") for i in range(30)]
    assert run(env, {A: [line(D)], B: first}) == {}


def test_success_must_be_on_the_same_site(env):
    post = {"method": "POST", "path": "/login.aspx"}
    fails = [line(D, i, **post) for i in range(25)]
    ok = line(D, 30, status=302, **post)
    assert ("brute_login_success", IP) not in run(env, {A: fails, B: [ok]})
    assert sites(run(env, {A: fails + [ok]})[("brute_login_success", IP)])[0] == A


def test_health_per_site(env):
    for ago in (3, 2, 1):
        env.write(day(ago), [line(day(ago))], site=A)
        if ago != 2:
            env.write(day(ago), [line(day(ago))], site=B)
    pipeline.run(env.cfg)
    h = storage.health(env.cfg)
    assert {s["site"]: s["missing"] for s in h["sites"]} == {A: [], B: [day(2)]} and not h["ok"]


def test_exception_on_one_site(env):
    with storage.db(env.cfg) as con:
        storage.add_exception(con, "web_sqli", IP, "", "test", None, A)
    attack = [line(D, query="id=1+union+select+1")]
    assert sites(run(env, {A: attack, B: attack})[("web_sqli", IP)]) == [B]


def test_settings_per_site(env, caplog):
    env.cfg.sites = {B: {"login_paths": "/compte/l'acces", "login_success_status": [204], "upload_paths": "/depot/"},
                     "www.faute.test": {}}
    posts = [line(D, i, method="POST", path="/compte/l'acces") for i in range(25)]
    script = [line(D, path="/depot/x.aspx")]
    alerts = run(env, {A: posts + script, B: posts + script})
    assert sites(alerts[("brute_login", IP)]) == [B]
    assert [k for k in alerts if k[0] == "shell_upload_dir"] == [("shell_upload_dir", f"{B}/depot/x.aspx")]
    assert "www.faute.test" in caplog.text


def test_renamed_folder(env):
    """Cas réel : fichiers d'abord à la racine, puis dans un dossier au nom du site."""
    env.write(day(2), [line(day(2))])
    env.run([line(D, query="id=1+union+select+1"), line(D, path="/new.aspx")])
    with storage.db(env.cfg) as con:
        con.execute("UPDATE alerts SET status='en cours', comment='vu'")
    (env.cfg.incoming / A).mkdir()
    for f in env.cfg.incoming.glob("*.log"):
        f.rename(env.cfg.incoming / A / f.name)
    assert pipeline.run(env.cfg)
    assert count(env) == 3 == count(env, f"site = '{A}'")
    alerts = env.alerts()
    assert set(alerts) == {("web_sqli", IP), ("shell_new_script", f"{A}/new.aspx")}
    assert all(a["status"] == "en cours" and a["comment"] == "vu" and sites(a) == [A] for a in alerts.values())
    with storage.db(env.cfg) as con:
        assert {r["path"] for r in con.execute("SELECT path FROM known_scripts")} == {f"{A}/default.aspx", f"{A}/new.aspx"}


def test_copy_to_another_site_is_not_a_move(env):
    p = env.write(D, [line(D)], site=A)
    pipeline.run(env.cfg)
    import shutil
    (env.cfg.incoming / B).mkdir()
    shutil.copy2(p, env.cfg.incoming / B / p.name)
    pipeline.run(env.cfg)
    assert count(env) == 2


def test_v1_database_is_migrated(env):
    env.cfg.data.mkdir()
    old = storage.SCHEMA
    for text in (", site TEXT NOT NULL DEFAULT ''", ", sites TEXT NOT NULL DEFAULT '[]'", ", site TEXT)"):
        assert text in old
        old = old.replace(text, ")" if text.endswith(")") else "")
    con = sqlite3.connect(env.cfg.db)
    con.executescript(old)
    con.execute("INSERT INTO imports(file, day, status, finished_at) VALUES('x/u_ex260101.log', '2026-01-01', 'ok', '')")
    con.execute("""INSERT INTO alerts(day, rule, family, actor, actor_type, severity, title, explanation, status, updated_at)
                   VALUES('2026-01-01', 'r', 'f', 'a', 'IP', 2, 't', 'e', 'résolue', '')""")
    con.commit()
    con.close()
    with storage.db(env.cfg) as con:
        assert con.execute("SELECT site FROM imports").fetchone()[0] == "x"
        assert tuple(con.execute("SELECT status, sites FROM alerts").fetchone()) == ("résolue", "[]")
