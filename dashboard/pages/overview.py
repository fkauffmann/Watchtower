"""Page Vue d'ensemble : alertes ouvertes, tendances et IP les plus à risque.

Les graphiques excluent les faux positifs ; les compteurs et le score ne portent que sur les alertes ouvertes."""
import altair as alt
import common as c
import streamlit as st

from watchtower import storage

st.title("🗼 Watchtower Dashboard")
df = c.alerts()
health = storage.health(c.cfg())
with storage.db(c.cfg()) as con:
    last = con.execute("SELECT max(day) AS day, max(finished_at) AS at FROM imports WHERE status='ok'").fetchone()

if not health["ok"]:
    st.warning("Problème de collecte détecté : voir la page Santé.", icon="⚠️")
if last["day"] is None:
    st.info("Aucune donnée. Lancez `python -m watchtower run`.")
    st.stop()
st.caption(f"Dernier jour analysé : {last['day']} · import terminé le {last['at']} UTC")
if df.empty:
    st.success("Aucune alerte.")
    st.stop()

selected = st.multiselect("Sites", c.sites(), format_func=c.site_label, placeholder="Tous les sites")
df = c.on_sites(df, selected)
if df.empty:
    st.success("Aucune alerte sur ces sites.")
    st.stop()

# --- Compteurs par sévérité
opened = df[df["status"].isin(["nouvelle", "en cours"])]
st.subheader("Alertes ouvertes")
for col, sev in zip(st.columns(4), (4, 3, 2, 1)):
    col.metric(c.ICONS[sev], int((opened["severity"] == sev).sum()), border=True)

# --- Graphiques, sans les faux positifs
real = df[df["status"] != "faux positif"].copy()
real["Sévérité"] = real["severity"].map(storage.SEVERITIES)
left, right = st.columns(2)
with left:
    st.subheader("Tendance par jour")
    trend = real.groupby(["day", "Sévérité", "severity"], as_index=False).size()
    st.altair_chart(alt.Chart(trend, height=300).mark_bar(size=22, stroke="white", strokeWidth=1).encode(
        x=alt.X("day:O", title=None, axis=alt.Axis(labelAngle=0, labelOverlap=True)),
        y=alt.Y("size:Q", title="Alertes"),
        color=alt.Color("Sévérité:N", sort=c.SEVERITY_ORDER, legend=alt.Legend(orient="top", title=None),
                        scale=alt.Scale(domain=c.SEVERITY_ORDER, range=c.SEVERITY_COLORS)),
        order=alt.Order("severity:Q", sort="descending"),
        tooltip=[alt.Tooltip("day:O", title="Jour"), "Sévérité:N", alt.Tooltip("size:Q", title="Alertes")]))
with right:
    st.subheader("Alertes par type")
    rules = real.groupby("title", as_index=False).size()
    st.altair_chart(alt.Chart(rules, height=300).mark_bar(color=c.SERIES, cornerRadiusEnd=4).encode(
        x=alt.X("size:Q", title="Alertes"),
        y=alt.Y("title:N", title=None, sort="-x", axis=alt.Axis(labelLimit=320)),
        tooltip=[alt.Tooltip("title:N", title="Type"), alt.Tooltip("size:Q", title="Alertes")]))

# --- Classement des IP
st.subheader("IP les plus à risque")
st.caption("Score : somme des alertes ouvertes, pondérées 1 (basse), 3 (moyenne), 10 (haute), 30 (critique). "
           "Sélectionnez une ligne pour ouvrir l'investigation.")
ips = opened[opened["actor_type"] == "IP"].copy()
ips["score"] = ips["severity"].map({1: 1, 2: 3, 3: 10, 4: 30})
top = (ips.groupby("actor").agg(Score=("score", "sum"), Alertes=("id", "count"), sev=("severity", "max"),
                                Familles=("family", lambda s: ", ".join(sorted(set(s)))),
                                Sites=("site_list", lambda s: c.site_text(sorted({x for v in s for x in v}))),
                                Dernier=("day", "max"))
       .sort_values("Score", ascending=False).head(15).reset_index())
top.insert(1, "Sévérité max", top.pop("sev").map(c.ICONS))
event = st.dataframe(top.rename(columns={"actor": "IP", "Dernier": "Dernier jour"}), hide_index=True,
                     on_select="rerun", selection_mode="single-row", key="top_ips")
if event.selection.rows:
    c.open_ip(top.iloc[event.selection.rows[0]]["actor"])
