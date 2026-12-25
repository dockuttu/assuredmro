# assuredmro.com — static site

Assured MRO (a dba of Huntington Hospitalist Group Inc) — nationwide Medical Review Officer services.

Plain static HTML in `site/` served by nginx behind Traefik on the VPS (31.97.135.220), same setup as hhghealth.org.

- `site/index.html` — home
- `site/pricing/index.html` — plans + cost estimator (Square checkout links, Jotform quote prefill)
- `site/switch-mro/index.html` — how to switch MROs
- `site/switch-mro/quest-diagnostics/index.html` — keep Quest and switch MROs
- `site/switch-mro/labcorp/index.html` — keep Labcorp and switch MROs
- `site/switch-mro/medtox/index.html` — keep MedTox and switch MROs
- `site/switch-mro/crl/index.html` — keep CRL and switch MROs
- `site/mro-pricing-explained/index.html` — published plan pricing
- `site/fmcsa-clearinghouse-mro/index.html` — FMCSA Clearinghouse reporting
- `site/non-dot-testing-guide/index.html` — non-DOT policy-based review
- `site/west-virginia-mro-services/index.html` — West Virginia MRO services
- `site/ohio-mro-services/index.html` — Ohio MRO services
- `site/kentucky-mro-services/index.html` — Kentucky MRO services
- `site/404.html` — custom not-found page
- `site/welcome/index.html` — post-checkout page (Square redirects here)
- `site/_conf/default.conf` — nginx config
- Online signup: https://assuredmro.com/portal/signup
- Email: info@assuredmro.com
- Quote form: https://form.jotform.com/262617390750055

## Deploy
On the VPS: `cd /root/assuredmro-src && ./deploy.sh` (auto-runs from the autodeploy cron once registered).

## DNS
A @ 31.97.135.220 · A www 31.97.135.220

## Client results portal — assuredmro.com/portal
`portal/` is a small FastAPI + SQLite app (same pattern as the HHG time clock). Staff post MRO-verified results
(with the signed report or CCF as a PDF/JPG/PNG); client users (TPAs or employers) sign in to view and download them.
- Data lives on the VPS in `/root/assuredmro/portal-data` (database, uploaded reports, session key). Nightly backup:
  `/root/backup-portal.sh` → `/root/backups/portal/portal-YYYY-MM-DD.tgz` (kept 90 days).
- First staff login: open https://assuredmro.com/portal/ and enter the one-time setup code (its SHA-256 is in
  docker-compose.yml). The setup page closes once a staff login exists.
- Email alerts ("new result ready", password links) go out from info@assuredmro.com once the mailbox password is
  entered under Email settings. Emails never include donor names or results.
- Lab setup: signed-in clients save lab names and account numbers at https://assuredmro.com/portal/labs
- Tests: `cd portal && python3 tests/test_portal.py && python3 tests/test_oauth.py && python3 tests/test_labs.py && python3 tests/test_chat.py`
