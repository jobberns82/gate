# Gate: werkafspraken voor Claude

- Eigenaar: Job. Altijd Nederlands. Rustig, één kleine genummerde stap tegelijk bij handelingen op de server; wacht op "done"/"check".
- Claude doet alle wijzigingen, commits en versies.
- Deze repository is openbaar: geen tokens, wachtwoorden, eigen domein, e-mailadressen of IP-adressen van thuis in code, tests of tekst.
- Python zonder extra pakketten voor de app zelf (uitzonderingen: `cryptography`, en `certbot` met de Cloudflare-plug-in als hulpprogramma voor certificaten). Nginx draait in dezelfde container. Logo is een hangslot met een poort.
- Frontend in `app/static/` (sinds 3.0.0 in de opbouw van Files, eigen kleur koper, ES-modules zonder pakketten): `core.js` (hulpmiddelen), `store.js` (gegevens en verversen), `actions.js` (een wijziging uitvoeren), `pages.js`, `service.js` (dienst toevoegen en bewerken), `settings.js`, `app.js` (schil en inloggen). `theme.css` heeft de kleuren van Gate; deel 1 van `style.css` is gelijk aan Shield. Een nieuw bestand ook in `FILES` in `app/server.py` zetten. Toevoegen en bewerken op een eigen pagina, vensters alleen om te bevestigen. Geen inline stijl of script (beveiligingsbeleid).
- Wijzigingen alleen via `app/actions.py`, na bevestiging. Nooit andere DNS-records, routes of proxy hosts overschrijven.
- Gate is zelf de reverse proxy (`app/engine.py`). Alles wat in de Nginx-config komt, wordt eerst gecontroleerd; een afgekeurde config wordt teruggezet.
- Na elke wijziging: versie in `VERSIE` ophogen, CHANGELOG.md bijwerken, testen en committen. **Pushen alleen als Job het zegt**, nooit direct na een wijziging.
- Zeg bij elke oplossing expliciet of het een omweg, noodoplossing of workaround is. Kies de meest standaard aanpak.
- Image: GitHub Actions bouwt `ghcr.io/jobberns82/gate:latest` bij elke push naar main.
