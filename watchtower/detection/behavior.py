"""Règles comportementales : seuils dans config.toml, section [detection].

Chaque règle est un appel à engine.collect() : une condition SQL retient les événements suspects, puis
`qualify` garde les acteurs (IP, compte ou script) qui dépassent le seuil."""
from .engine import collect

SCAN, BRUTE, SHELL = "Scans", "Force brute", "Webshells et anomalies"

# Vrais refus d'identifiants. Les 401 de négociation NTLM/Kerberos (win32 5 ou 2148074254) sont exclus.
AUTH_FAIL = ("(status = 401 AND win32 IN "
             "(1326, 1327, 1328, 1329, 1330, 1331, 1793, 1907, 1909, 2148074252))")


def run(ctx):
    """Exécute toutes les règles comportementales et retourne leurs alertes."""
    c = ctx.cfg.detection
    window = f"INTERVAL {int(c['window_minutes'])} MINUTE"
    login = "(method = 'POST' AND is_login)"
    mins = c["window_minutes"]
    alerts = []

    def burst(limit):
        """SQL : acteurs ayant au moins `limit` événements dans une même fenêtre de temps."""
        return (f"SELECT actor, max(n) AS metric FROM (SELECT actor, count(*) AS n FROM m "
                f"GROUP BY actor, time_bucket({window}, ts)) GROUP BY actor HAVING max(n) >= {int(limit)}")

    # --- Attaques web : le serveur a attendu le délai injecté, l'injection a donc probablement réussi.
    delay = (r"greatest(coalesce(try_cast(nullif(regexp_extract(decoded, "
             r"'waitfor\s+delay\s+[''\"]?\d+:\d+:(\d+)', 1), '') AS INT), 0), "
             r"coalesce(try_cast(nullif(regexp_extract(decoded, 'sleep\s*\(\s*(\d+)', 1), '') AS INT), 0))")
    alerts += collect(
        ctx, "web_sqli_delay", "Attaques web", "Injection SQL temporelle probablement réussie", 4,
        f"{delay} >= 2 AND time_taken >= {delay} * 1000",
        explain=lambda r: f"{r['hits']} requête(s) contenant une pause SQL ont duré au moins le délai injecté. "
                          "À vérifier en priorité.")

    # --- Scans
    alerts += collect(
        ctx, "scan_404", SCAN, "Rafale de 404", 2, "status = 404",
        qualify=f"""SELECT actor, sum(first_hit) AS metric FROM (
                      SELECT actor, count(DISTINCT path) AS n,
                             count(DISTINCT path) FILTER (first_hit) AS first_hit
                      FROM (SELECT actor, path, ts,
                                   row_number() OVER (PARTITION BY actor, path ORDER BY ts) = 1 AS first_hit FROM m)
                      GROUP BY actor, time_bucket({window}, ts))
                    GROUP BY actor HAVING max(n) >= {int(c['scan_404_per_window'])}
                                       OR sum(first_hit) >= {int(c['scan_404_per_day'])}""",
        explain=lambda r: f"{int(r['metric'])} URL inexistantes distinctes demandées ({r['hits']} réponses 404).")

    # --- Force brute
    alerts += collect(
        ctx, "brute_http", BRUTE, "Force brute sur authentification HTTP", 2, AUTH_FAIL,
        qualify=burst(c["auth_failures_per_window"]),
        explain=lambda r: f"{r['hits']} échecs d'authentification, jusqu'à {r['metric']} en {mins} min.")
    alerts += collect(
        ctx, "brute_login", BRUTE, "Force brute sur formulaire de login", 2, f"{login} AND NOT login_ok",
        qualify=burst(c["login_posts_per_window"]),
        explain=lambda r: f"{r['hits']} POST en échec sur une page de login, jusqu'à {r['metric']} en {mins} min.")
    alerts += collect(
        ctx, "brute_spray", BRUTE, "Une IP vise plusieurs comptes", 3, f"{AUTH_FAIL} AND username IS NOT NULL",
        qualify=f"SELECT actor, count(DISTINCT lower(username)) AS metric FROM m GROUP BY actor "
                f"HAVING count(DISTINCT lower(username)) >= {int(c['spray_accounts'])}",
        explain=lambda r: f"{r['metric']} comptes distincts en échec depuis cette IP.")
    alerts += collect(
        ctx, "brute_distributed", BRUTE, "Un compte visé par plusieurs IP", 3, AUTH_FAIL, actor="username",
        qualify=f"SELECT actor, count(DISTINCT ip) AS metric FROM m GROUP BY actor "
                f"HAVING count(DISTINCT ip) >= {int(c['distributed_ips'])}",
        explain=lambda r: f"Échecs sur ce compte depuis {r['metric']} IP distinctes.")

    # Succès précédé, dans l'heure et sur le même site, d'au moins N échecs (même compte, ou compte non journalisé).
    hour = "ORDER BY ts RANGE BETWEEN INTERVAL 1 HOUR PRECEDING AND CURRENT ROW"
    alerts += collect(
        ctx, "brute_http_success", BRUTE, "Connexion réussie après de nombreux échecs", 4,
        f"{AUTH_FAIL} OR (username IS NOT NULL AND status < 400)",
        qualify=f"""SELECT actor, max(fails) AS metric FROM (
                      SELECT actor, status, coalesce(sum(CASE WHEN {AUTH_FAIL} AND username IS NOT NULL THEN 1 END)
                               OVER (PARTITION BY actor, site, lower(username) {hour}), 0)
                           + coalesce(sum(CASE WHEN {AUTH_FAIL} AND username IS NULL THEN 1 END)
                               OVER (PARTITION BY actor, site {hour}), 0) AS fails
                      FROM m WHERE actor IN (SELECT actor FROM m WHERE status = 401))
                    WHERE status < 400 GROUP BY actor HAVING max(fails) >= {int(c['auth_failures_per_window'])}""",
        explain=lambda r: f"Connexion acceptée après {int(r['metric'])} échecs dans l'heure.")
    alerts += collect(
        ctx, "brute_login_success", BRUTE, "Login réussi après de nombreux échecs", 4, login,
        qualify=f"""SELECT actor, max(fails) AS metric FROM (
                      SELECT actor, login_ok, sum(CASE WHEN login_ok THEN 0 ELSE 1 END)
                             OVER (PARTITION BY actor, site {hour}) AS fails FROM m)
                    WHERE login_ok GROUP BY actor
                    HAVING max(fails) >= {int(c['login_posts_per_window'])}""",
        explain=lambda r: f"Login accepté après {int(r['metric'])} POST en échec dans l'heure.")

    # --- Webshells et anomalies
    served = "script IS NOT NULL AND status BETWEEN 200 AND 299"
    alerts += collect(
        ctx, "shell_new_script", SHELL, "Script jamais vu", lambda r: 1 if r["metric"] else 2,
        f"{served} AND script_key IN (SELECT script_key FROM new_scripts)", actor="script_key",
        qualify="SELECT DISTINCT actor, h.learning AS metric FROM m JOIN history_sites h ON h.site = m.site",
        explain=lambda r: f"Première apparition de ce script sur ce site ({r['hits']} requêtes, {r['ips']} IP, "
                          f"{r['posts']} POST)." + (" Période d'apprentissage." if r["metric"] else ""))
    alerts += collect(
        ctx, "shell_upload_dir", SHELL, "Script exécuté dans un dossier d'upload",
        lambda r: 3 if r["posts"] else 2, f"{served} AND in_upload", actor="script_key",
        explain=lambda r: f"Script servi depuis un dossier de fichiers ({r['hits']} requêtes, {r['ips']} IP, "
                          f"{r['posts']} POST).")
    alerts += collect(
        ctx, "shell_rare_script", SHELL, "Script appelé par très peu d'IP", 1, served, actor="script_key",
        qualify=f"""SELECT actor, count(DISTINCT ip) AS metric FROM m GROUP BY actor
                    HAVING count(DISTINCT ip) <= {int(c['rare_script_max_ips'])}
                       AND count(*) >= {int(c['rare_script_min_hits'])}
                       AND count(*) FILTER (method = 'POST') > 0 AND count(referer) = 0""",
        explain=lambda r: f"{r['hits']} requêtes depuis {r['metric']} IP, dont {r['posts']} POST, sans aucun Referer.")
    alerts += collect(
        ctx, "anomaly_outbound", SHELL, "Volume sortant inhabituel", 2, "sc_bytes > 0",
        qualify=f"""SELECT actor, mb AS metric FROM (
                      SELECT actor, mb, quantile_cont(mb, 0.99) OVER () AS p99
                      FROM (SELECT actor, sum(sc_bytes) / 1e6 AS mb FROM m GROUP BY actor))
                    WHERE mb >= {float(c['outbound_min_mb'])} AND mb >= {float(c['outbound_factor'])} * p99""",
        explain=lambda r: f"{r['metric']:.0f} Mo envoyés à cette IP dans la journée.")

    # Seulement sur les sites ayant terminé leur apprentissage.
    tz = ctx.cfg.general["timezone"]
    night = (f"username IS NOT NULL AND status < 400 AND hour((ts AT TIME ZONE 'UTC') AT TIME ZONE '{tz}') "
             f"BETWEEN {int(c['night_start_hour'])} AND {int(c['night_end_hour']) - 1}")
    alerts += collect(
        ctx, "anomaly_night", SHELL, "Activité nocturne inhabituelle", 1,
        f"{night} AND site IN (SELECT site FROM history_sites WHERE NOT learning)", actor="username",
        qualify=f"""SELECT actor, count(*) AS metric FROM m
                    WHERE actor NOT IN (SELECT username FROM history WHERE {night})
                    GROUP BY actor HAVING count(*) >= {int(c['night_min_requests'])}""",
        explain=lambda r: f"{r['hits']} requêtes de nuit, sans activité nocturne les jours précédents.")
    return alerts
