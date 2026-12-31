"""Point d'entrée du dashboard : streamlit run dashboard/app.py

Configure la page et déclare la navigation. Chaque écran est un script de `pages/`."""
import common  # noqa: F401  (ajoute la racine du projet au chemin)
import streamlit as st

st.set_page_config(page_title="Watchtower", page_icon="🗼", layout="wide")
# Masque l'export CSV natif des tableaux, qui ne neutralise pas les formules.
st.html("<style>[data-testid='stElementToolbar']{display:none}</style>")
st.navigation([
    st.Page("pages/overview.py", title="Vue d'ensemble", icon="📊", default=True),
    st.Page("pages/alerts.py", title="Alertes", icon="🚨"),
    st.Page("pages/ip.py", title="Investigation IP", icon="🔎"),
    st.Page("pages/search.py", title="Recherche", icon="🗂️"),
    st.Page("pages/health.py", title="Santé", icon="🩺"),
    st.Page("pages/about.py", title="À propos", icon="ℹ️"),
]).run()
