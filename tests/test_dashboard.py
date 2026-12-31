"""Tests du dashboard : affichage sans risque de contenu hostile, formulaires, export CSV, accès local."""
from pathlib import Path

import pytest
from conftest import ROOT, day, line

from watchtower import config, storage

D = day()
XSS = "<script>alert(1)</script>"


# Une attaque par famille, avec du HTML hostile dans le User-Agent.
ATTACK = ([line(D, i, query="id=1+union+select+1", ua=XSS) for i in range(3)]
          + [line(D, path="/.env", status=404)]
          + [line(D, i, method="POST", path="/login.aspx") for i in range(25)]
          + [line(D, method="POST", path="/uploads/shell.aspx", ref="-")])


@pytest.mark.parametrize("page", ["overview", "alerts", "ip", "search", "health", "about"])
def test_pages_render_hostile_content_as_text(env, monkeypatch, page):
    from streamlit.testing.v1 import AppTest
    monkeypatch.syspath_prepend(str(ROOT / "dashboard"))
    alerts = env.run(ATTACK)
    assert {a["family"] for a in alerts.values()} == {"Attaques web", "Scans", "Force brute", "Webshells et anomalies"}
    monkeypatch.setattr(config, "load", lambda path=None: env.cfg)
    app = AppTest.from_file(str(ROOT / "dashboard" / "pages" / f"{page}.py"), default_timeout=30)
    app.session_state["ip"] = "198.51.100.1"
    app.session_state["search_query"] = ([], [], None)
    app.run()
    assert not app.exception
    assert not any("<script" in m.value.lower() for m in app.markdown)


def test_safe_csv(monkeypatch):
    import pandas as pd
    monkeypatch.syspath_prepend(str(ROOT / "dashboard"))
    import common
    out = common.safe_csv(pd.DataFrame({"a": ["=cmd()", "ok", None], "b": [-1, 2, 3]})).decode("utf-8-sig")
    assert "'=cmd()" in out and ";-1" in out


def test_streamlit_is_local_only():
    assert 'address = "127.0.0.1"' in (Path(ROOT) / ".streamlit/config.toml").read_text(encoding="utf-8")


@pytest.fixture
def page(env, monkeypatch):
    """Fonction ouvrant une page du dashboard sur l'environnement de test."""
    from streamlit.testing.v1 import AppTest
    monkeypatch.syspath_prepend(str(ROOT / "dashboard"))
    monkeypatch.setattr(config, "load", lambda path=None: env.cfg)
    return lambda name: AppTest.from_file(str(ROOT / "dashboard" / "pages" / f"{name}.py"), default_timeout=30).run()


def test_search_form(env, page):
    env.run(ATTACK)
    app = page("search")
    field = lambda name: next(t for t in app.text_input if t.label.startswith(name))
    field("URL").input("union select")
    field("Code").input("2xx")
    app.button[0].click().run()
    assert not app.exception and len(app.dataframe[0].value) == 3
    field("Code").input("abc")
    app.button[0].click().run()
    assert app.error and not app.exception


def test_alert_forms(env, page):
    env.run([line(D, query="id=1+union+select+1")])
    app = page("alerts")
    # AppTest ne sait pas cliquer sur une ligne : on injecte la sélection du tableau.
    import streamlit as st
    real = st.dataframe
    from types import SimpleNamespace as NS
    with pytest.MonkeyPatch.context() as m:
        m.setattr(st, "dataframe", lambda *a, **k: NS(selection=NS(rows=[0])) if k.get("on_select") else real(*a, **k))
        app.run()
        app.selectbox[0].select("en cours")
        app.text_area[0].input("à suivre")
        next(b for b in app.button if b.label == "Enregistrer").click().run()
        assert not app.exception
        a = env.alerts()[("web_sqli", "198.51.100.1")]
        assert (a["status"], a["comment"]) == ("en cours", "à suivre")
        next(b for b in app.button if b.label == "Créer l'exception").click().run()
        assert app.error  # motif manquant
        next(t for t in app.text_input if t.label.startswith("Motif")).input("test interne")
        next(b for b in app.button if b.label == "Créer l'exception").click().run()
        assert not app.exception
    assert env.alerts()[("web_sqli", "198.51.100.1")]["status"] == "faux positif"
    with storage.db(env.cfg) as con:
        e = dict(con.execute("SELECT * FROM exceptions").fetchone())
    assert (e["rule"], e["ip"], e["reason"]) == ("web_sqli", "198.51.100.1", "test interne")


def test_purge_needs_confirmation(env, page):
    d = day(120)
    log = env.write(d, [line(d)])
    app = page("health")
    button = lambda label: next(b for b in app.button if label in b.label)
    button("Purger").click().run()
    assert not app.exception and log.exists() and button("Supprimer définitivement").disabled
    next(c for c in app.checkbox if "confirme" in c.label).check().run()
    assert log.exists()
    button("Supprimer définitivement").click().run()
    assert not app.exception and not log.exists()
    assert any("Purge terminée" in s.value for s in app.success)
