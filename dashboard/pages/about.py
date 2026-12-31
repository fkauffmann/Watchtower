"""Page À propos : présentation du projet, auteur, licence et dépôt Git."""
import streamlit as st

REPO = "https://github.com/fkauffmann/Watchtower"

st.title("🗼 Watchtower 0.0.2")
st.markdown("Mini-SIEM local : analyse quotidienne des logs IIS, détection des menaces et suivi des alertes.")
st.markdown(f"""
- **Auteur :** [@fkauffmann](https://github.com/fkauffmann)
- **Licence :** MIT
- **Dépôt Git :** [{REPO}]({REPO})
""")
