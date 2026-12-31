"""Fonctions partagées par les pages : lecture des alertes et des événements, libellés, composants.

Les logs contiennent du texte choisi par des attaquants : l'afficher avec st.text, st.code ou
st.dataframe, jamais avec st.markdown, st.write ou st.html."""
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
    """Configuration, relue à chaque appel."""
    return config.load()


def alerts() -> pd.DataFrame:
    """Toutes les alertes, les plus graves d'abord ; `site_list` contient les sites décodés."""
    with storage.db(cfg()) as con:
        df = pd.read_sql_query("SELECT * FROM alerts ORDER BY severity DESC, day DESC, hits DESC", con)
    df["site_list"] = [json.loads(s) for s in df["sites"]]
    return df


def sites() -> list[str]:
    """Sites ayant au moins un import."""
    with storage.db(cfg()) as con:
        return [r["site"] for r in con.execute("SELECT DISTINCT site FROM imports ORDER BY site")]


def site_label(site) -> str:
    """Nom affiché d'un site ; vide = logs placés directement dans `incoming`."""
    return site or "(racine)"


def on_sites(df, selected):
    """Alertes visant au moins un des sites choisis ; aucun choix = tous."""
    return df[[bool(set(s) & set(selected)) for s in df["site_list"]]] if selected else df


def site_text(site_list) -> str:
    """Liste de sites sous forme de texte."""
    return ", ".join(site_label(s) for s in site_list)


@st.cache_data(show_spinner="Lecture des événements...", max_entries=50, ttl=600)
def _events(days, sql, params, stamp):
    """Requête mise en cache ; `stamp` ne sert qu'à invalider le cache après un import."""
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
    """Ouvre la page Investigation sur cette IP."""
    st.session_state["ip"] = ip
    st.switch_page("pages/ip.py")


# Streamlit n'a pas de bouton de copie natif. Le texte passe par `data`, jamais par le HTML.
_copy_button = st.components.v2.component(
    "copy_button",
    html='<button type="button"></button>',
    css="""
    button {
        min-height: 2.5rem; padding: 0.25rem 0.75rem; box-sizing: border-box; white-space: nowrap;
        font: inherit; font-size: 0.875rem; line-height: 1.6; color: inherit; cursor: pointer;
        background: var(--st-background-color); border: 1px solid var(--st-border-color);
        border-radius: var(--st-button-radius);
    }
    button:hover, button:focus-visible {
        color: var(--st-primary-color); border-color: var(--st-primary-color); outline: none;
    }
    """,
    js="""
    export default function({ data, parentElement }) {
        const button = parentElement.querySelector("button");
        let timer;
        button.textContent = data.label;
        button.onclick = async () => {
            let message = "✅ Copié";
            try {
                await navigator.clipboard.writeText(data.text);
            } catch {
                message = "⚠️ Copie impossible";
            }
            button.textContent = message;
            clearTimeout(timer);
            timer = setTimeout(() => { button.textContent = data.label; }, 1500);
        };
        return () => clearTimeout(timer);
    }
    """)


def copy_button(label, text, key):
    """Bouton qui copie `text` dans le presse-papiers du navigateur."""
    _copy_button(data={"label": label, "text": text}, key=key, width="content")
