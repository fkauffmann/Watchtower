"""Page Recherche : recherche multicritère dans les événements, avec export CSV.

Les valeurs saisies sont toujours passées en paramètres SQL, jamais insérées dans la requête."""
import common as c
import streamlit as st

# Nombre maximal d'événements affichés et exportés.
LIMIT = 10_000

st.title("Recherche")
days = c.period("search_days")
with st.form("search"):
    c1, c2, c3 = st.columns(3)
    ip = c1.text_input("IP")
    url = c2.text_input("URL ou paramètres contiennent")
    ua = c3.text_input("User-Agent contient")
    user = c1.text_input("Utilisateur contient")
    status = c2.text_input("Code", placeholder="404, 5xx")
    method = c3.selectbox("Méthode", ["", "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS"])
    site = c1.selectbox("Site", [None, *c.sites()],
                        format_func=lambda s: "Tous les sites" if s is None else c.site_label(s))
    submitted = st.form_submit_button("Rechercher")

# Traduit le formulaire en conditions SQL, gardées en session pour survivre aux réexécutions de la page.
if submitted:
    where, params, error = [], [], None
    for value, cond in ((ip, "ip = ?"), (url, "contains(decoded, lower(?))"),
                        (ua, "contains(lower(replace(ua, '+', ' ')), lower(?))"),
                        (user, "contains(lower(username), lower(?))"), (method, "method = ?")):
        if value.strip():
            where.append(cond)
            params.append(value.strip())
    if site is not None:
        where.append("site = ?")
        params.append(site)
    code = status.strip().lower()
    if code.isascii() and code.isdigit():
        where.append("status = ?")
        params.append(int(code))
    elif len(code) == 3 and code[0] in "12345" and code[1:] == "xx":
        where.append("status // 100 = ?")
        params.append(int(code[0]))
    elif code:
        error = "Code invalide : utilisez par exemple 404 ou 5xx."
    st.session_state["search_query"] = (where, params, error)

if "search_query" not in st.session_state:
    st.stop()
where, params, error = st.session_state["search_query"]
if error:
    st.error(error)
    st.stop()
# `cond` n'assemble que des fragments écrits ci-dessus ; les valeurs restent dans `params`.
cond = " AND ".join(where) or "true"
total = int(c.events(days, f"SELECT count(*) AS n FROM ev WHERE {cond}", params)["n"][0])
st.caption(f"{total:,} événement(s)".replace(",", " ")
           + (f" ; seuls les {LIMIT} plus récents sont affichés et exportés." if total > LIMIT else ""))
if total:
    df = c.events(days, f"""SELECT ts AS "Heure", site AS "Site", ip AS "IP", method AS "Méthode", path AS "URL",
        query AS "Paramètres", status AS "Code", username AS "Utilisateur", ua AS "User-Agent",
        referer AS "Referer", sc_bytes AS "Octets envoyés", time_taken AS "Durée (ms)"
        FROM ev WHERE {cond} ORDER BY ts DESC LIMIT {LIMIT}""", params).copy()
    df["Heure"] = c.local(df["Heure"])
    df["Site"] = df["Site"].map(c.site_label)
    st.dataframe(df, hide_index=True, height=560)
    st.download_button("Exporter en CSV", c.safe_csv(df), "watchtower_recherche.csv", "text/csv")
