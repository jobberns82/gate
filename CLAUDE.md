# Gate: werkafspraken voor Claude

- Eigenaar: Job. Altijd Nederlands. Rustig, één kleine genummerde stap tegelijk bij handelingen op de server; wacht op "done"/"check".
- Claude doet alle wijzigingen, commits en versies.
- Deze repository is openbaar: geen tokens, wachtwoorden, eigen domein, e-mailadressen of IP-adressen van thuis in code, tests of tekst.
- Python zonder extra pakketten (uitzondering: `cryptography` voor pushmeldingen), frontend in `app/static/`. Vormgeving zoals Watt, in oranje tinten.
- Wijzigingen (fase 2) alleen via `app/actions.py`, na bevestiging. Nooit andere DNS-records, routes of proxy hosts overschrijven.
- Na elke wijziging: versie in `VERSIE` ophogen, CHANGELOG.md bijwerken, testen, commit en push.
- Image: GitHub Actions bouwt `ghcr.io/jobberns82/gate:latest` bij elke push naar main.
