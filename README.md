# Watchtower

Local mini SIEM: daily IIS log analysis, threat detection, Streamlit dashboard.

<img src="README.png" alt="Overview page of the Watchtower dashboard" style="border: 1px solid #ccccCc">

## Content

- [Installation](#installation)
- [Usage](#usage)
- [Sites](#sites)
- [Detection rules](#detection-rules)
- [Settings](#settings)
- [Limitations](#limitations)
- [License](#license)

The dashboard, alerts and logs are in French; labels are quoted here as they appear on screen.

## Installation
Watchtower runs on Windows (tested with Python 3.14).
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```
Then put the IIS logs in `logs\iis`, with [one folder per site](#sites).

## Usage
```powershell
.\.venv\Scripts\python.exe -m watchtower run                    # import and analyse new days
.\.venv\Scripts\python.exe -m watchtower reprocess 2026-12-23   # analyse a day again
.\.venv\Scripts\python.exe -m watchtower purge                  # delete expired data
powershell -ExecutionPolicy Bypass -File scripts\start_dashboard.ps1            # http://127.0.0.1:8501
powershell -ExecutionPolicy Bypass -File scripts\register_task.ps1 -At 06:00    # analyse every day at 06:00
.\.venv\Scripts\python.exe -m pytest tests                      # run the tests
```
- Only completed UTC days are analysed.
- The scheduled task runs when the user has an open session; a missed run is caught up.
- Log file: `data\watchtower.log`.

## Sites
One folder per site under the `logs/iis` directory set in `config.toml` (IIS uses the same file names for every site):
```
logs/iis/www.site-a.lu/u_ex261223.log
logs/iis/www.site-b.lu/u_ex261223.log
```
- Add a site: create its folder. Its first 7 days are a learning period.
- Site-specific settings: `[sites."folder-name"]` section of `config.toml` (see [Settings](#settings)).
- Rename a folder: the data follows at the next `run`, provided the files keep their modification date.
- An IP that targets several sites raises a single alert per rule, with the list of sites.

## Detection rules
There are two kinds of rules:

| Kind | Where | Detects | Edited in |
|---|---|---|---|
| Signatures | `rules/iis_signatures.yaml` | a pattern in a request (`union select`, `/.env`, `sqlmap`...) | the YAML file, no coding needed |
| Behaviour | `watchtower/detection/behavior.py` | repetition or an anomaly (burst of 404s, brute force...) | `config.toml` for the thresholds |

Each rule creates at most one alert per day and per actor (IP, account or script).

### Built-in signatures

| `id` | Detects | Searches in | Severity | +1 on 2xx |
|---|---|---|---|---|
| `web_sqli` | SQL injection | `url` | 2 | yes |
| `web_xss` | Cross-site scripting | `url` | 2 | yes |
| `web_traversal` | Directory traversal | `url` | 2 | yes |
| `web_command` | Command execution, Log4Shell, Shellshock | `all` | 2 | yes |
| `scan_tool` | Known scanning tool | `ua` | 2 | no |
| `scan_sensitive` | Search for sensitive files | `url` | 2 | yes |
| `scan_method` | Rare HTTP method | `method` | 1 | no |

### Anatomy of a signature
```yaml
- id: scan_admin
  family: Scans
  title: Recherche de consoles d'administration
  target: url
  severity: 2
  success_raises: true
  patterns:
    - '^[^?]*/(manager/html|solr/admin|jenkins)(/|\?|$)'
```
All fields are required.

| Field | Purpose |
|---|---|
| `id` | Unique identifier, including among behaviour rules: lowercase letters, digits and `_`. |
| `family` | Family shown and filterable in the dashboard. Reuse an existing one where possible: it is used for [correlation](#how-severity-is-calculated). |
| `title` | Name of the alert in the dashboard. |
| `target` | Part of the request that is examined (see below). |
| `severity` | 1 low, 2 medium, 3 high, 4 critical. |
| `success_raises` | `true`: severity goes up by 1 if the server answered 2xx to at least one request. |
| `patterns` | Regular expressions; a single match triggers the rule. Never leave the list empty: all traffic would match. |

| `target` | Text examined |
|---|---|
| `url` | Path and parameters, as `/path?parameters` |
| `ua` | User-Agent |
| `headers` | User-Agent and Referer |
| `all` | URL, User-Agent and Referer |
| `method` | HTTP method |

### Writing a pattern
- **All lowercase**: the text is converted before matching. `SELECT` will never match anything.
- **Plain text, not encoded**: the URL is decoded up to 3 times, and SQL comments `/*...*/` become a space. Write `<\s*script`, not `%3cscript`.
- **RE2 syntax**: no lookahead `(?=...)`, lookbehind or backreference `\1`.
- **In single quotes** in the YAML, to keep each `\` as is. Double any single quote inside the pattern: `'''\s*--'` searches for `'--`.
- **Path only**: start with `^[^?]*` to ignore the parameters. Otherwise `/search?q=/jenkins` would trigger the rule.
- **Specific**: put `\b`, `/` or `(\?|$)` around short words to limit false positives.

### Adding or changing a signature
1. Edit `rules/iis_signatures.yaml`.
2. Add a case to `test_signature_positive` (`tests/test_detection.py`) and, if useful, a legitimate request to `test_benign_traffic_has_no_alert`:
   ```python
   ("scan_admin", {"path": "/solr/admin/", "status": 404}),
   ```
3. Run the tests, which use the real rules file:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest tests\test_detection.py
   ```
4. Reprocess a day that has already been imported, then check the alerts in the dashboard:
   ```powershell
   .\.venv\Scripts\python.exe -m watchtower reprocess 2026-12-23
   ```

Good to know:
- A change only applies to future analyses. Each past day needs its own `reprocess`, within the event retention period (30 days).
- `reprocess` updates the alerts of that day. Those that no longer trigger are deleted, unless they have a comment or a status other than "nouvelle" (new).
- An invalid rule stops the analysis ("Analyse interrompue" in the log file). Days imported during the failure are not picked up again by `run`: fix the rule, then `reprocess` each of them.
- To disable a signature, comment it out with `#`.
- Changing an `id` creates a new rule: exceptions tied to the old one no longer apply.

### Behaviour rules
Thresholds are set in the `[detection]` section of `config.toml`. Applying them to past days also requires a `reprocess`.

| `id` | Triggers when | Severity | Settings |
|---|---|---|---|
| `web_sqli_delay` | a request containing an SQL pause took at least the injected delay | 4 | |
| `scan_404` | an IP requests many distinct URLs that do not exist | 2 | `scan_404_per_window`, `scan_404_per_day` |
| `brute_http` | an IP accumulates HTTP authentication failures (401) | 2 | `auth_failures_per_window` |
| `brute_login` | an IP accumulates failed POSTs on a login page | 2 | `login_posts_per_window`, `login_paths`, `login_success_status` |
| `brute_spray` | an IP fails on several accounts | 3 | `spray_accounts` |
| `brute_distributed` | an account has failures from several IPs | 3 | `distributed_ips` |
| `brute_http_success` | an HTTP sign-in succeeds after many failures within the hour | 4 | `auth_failures_per_window` |
| `brute_login_success` | a login succeeds after many failures within the hour | 4 | `login_posts_per_window`, `login_paths`, `login_success_status` |
| `shell_new_script` | a script responds for the first time on a site | 2 (1 during learning) | `learning_days` (`[general]` section) |
| `shell_upload_dir` | a script responds from an upload folder | 2 (3 with a POST) | `upload_paths` |
| `shell_rare_script` | a script receives POSTs from very few IPs, with no Referer | 1 | `rare_script_max_ips`, `rare_script_min_hits` |
| `anomaly_outbound` | an IP receives an unusual volume of data | 2 | `outbound_min_mb`, `outbound_factor` |
| `anomaly_night` | an account becomes active at night, after the learning period | 1 | `night_start_hour`, `night_end_hour`, `night_min_requests` |

`window_minutes` sets the length of the windows used by `scan_404`, `brute_http` and `brute_login`.

### How severity is calculated
1. The rule gives the starting severity.
2. `success_raises` adds 1 if the server answered 2xx.
3. Correlation adds 1 to the alerts of an IP that has alerts from at least two families on the same day. Only alerts of severity 2 or higher count and are raised.

The maximum is 4. Example: an SQL injection (2) that gets a 200 response (+1), from an IP that also looks for `/.env` (+1), becomes critical (4).

### Dismissing a false positive
If the rule is right but a source is legitimate (internal scanner, monitoring), create an exception rather than changing the pattern: on the **Alertes** page, select the alert, then fill in **Créer une exception** (create an exception).

- It targets an IP, a URL or both. `*` is accepted at the end: `10.0.*`, `/api/*`.
- It applies to the alert's rule or to all rules, on one site or on all of them.
- A reason is required. Expiry defaults to 90 days.
- It takes effect at the next analysis, or right away with `reprocess`.

If the false positive involves many different IPs and URLs, fix the pattern or the threshold instead.

## Settings
Everything is in `config.toml`:

| Section | Content |
|---|---|
| `[paths]` | log and data folders, signature file |
| `[general]` | display time zone, retention, length of the learning period |
| `[detection]` | thresholds, login URLs, upload folders |
| `[sites."folder-name"]` | site-specific settings |

Only `login_paths`, `login_success_status` and `upload_paths` can differ from one site to another; thresholds are shared by all sites.
```toml
[sites."www.site-a.lu"]
login_paths = '/account/login'
login_success_status = [302]
```
To use another configuration file: `--config` option before the command, or `WATCHTOWER_CONFIG` environment variable.

## Limitations
- IIS does not log the body of POST requests: an injection in a form is invisible.
- If one folder contains several sites, the `cs-host` field is needed to tell them apart.
- A 2xx response does not prove that an attack succeeded: the page may ignore the parameter.
- Watchtower never deletes the source logs automatically. To remove them, use the manual purge on the **Santé** (health) page: after confirmation, it permanently deletes source IIS logs, events, alerts and import history older than 3 months. Otherwise, their retention must be managed separately (GDPR).

## License
Released under the [MIT License](LICENSE).
