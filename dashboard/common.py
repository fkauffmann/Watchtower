"""Fonctions partagées par les pages.

Les logs contiennent du texte choisi par des attaquants : l'afficher avec st.text, st.code ou
st.dataframe, jamais avec st.markdown, st.write ou st.html.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd
import streamlit as st

from watchtower import config, storage

ICONS = {4: "🔴 Critique", 3: "🟠 Haute", 2: "🟡 Moyenne", 1: "⚪ Basse"}
SEVERITY_ORDER = ["Critique", "Haute", "Moyenne", "Basse"]
SEVERITY_COLORS = ["#dc3c3d", "#f18a59", "#fbb315", "#9c9c9c"]
SERIES = "#338ced"
STATUSES = storage.STATUSES


def cfg():
    return config.load()


def alerts() -> pd.DataFrame:
    with storage.db(cfg()) as con:
        df = pd.read_sql_query("SELECT * FROM alerts ORDER BY severity DESC, day DESC, hits DESC", con)
    df["site_list"] = [json.loads(s) for s in df["sites"]]
    return df


def sites() -> list[str]:
    with storage.db(cfg()) as con:
        return [r["site"] for r in con.execute("SELECT DISTINCT site FROM imports ORDER BY site")]


def site_label(site) -> str:
    return site or "(racine)"


def on_sites(df, selected):
    """Alertes visant au moins un des sites choisis ; aucun choix = tous."""
    return df[[bool(set(s) & set(selected)) for s in df["site_list"]]] if selected else df


def site_text(site_list) -> str:
    return ", ".join(site_label(s) for s in site_list)


@st.cache_data(show_spinner="Lecture des événements...", max_entries=50, ttl=600)
def _events(days, sql, params, stamp):
    return storage.query_events(cfg(), days, sql, params)


def events(days, sql, params=()):
    """Requête sur les événements, en cache jusqu'au prochain import."""
    with storage.db(cfg()) as con:
        stamp = con.execute("SELECT max(finished_at) FROM imports").fetchone()[0]
    return _events(tuple(days), sql, tuple(params), stamp)


def local(series):
    """UTC vers l'heure locale configurée, sans fuseau, pour l'affichage."""
    return (pd.to_datetime(series).dt.tz_localize("UTC")
            .dt.tz_convert(cfg().general["timezone"]).dt.tz_localize(None))


def safe_csv(df) -> bytes:
    """CSV pour Excel, avec neutralisation des formules (injection CSV)."""
    def cell(v):
        return "'" + v if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@")) else v
    return df.map(cell).to_csv(index=False, sep=";").encode("utf-8-sig")


def period(key):
    """Sélecteur de période parmi les jours disponibles."""
    days = storage.available_days(cfg())
    if not days:
        st.info("Aucun événement importé. Lancez `python -m watchtower run`.")
        st.stop()
    if len(days) == 1:
        return days
    first, last = st.select_slider("Période (jours UTC)", options=days, value=(days[0], days[-1]), key=key)
    return [d for d in days if first <= d <= last]


def open_ip(ip):
    st.session_state["ip"] = ip
    st.switch_page("pages/ip.py")
