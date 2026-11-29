# Gate

Wat is van buiten bereikbaar? Cloudflare-tunnel en Nginx Proxy Manager in gewone taal.

## Fase 1: alleen kijken

Gate wijzigt niets in Cloudflare of NPM.

- Status van de tunnel
- Per dienst: staat hij goed in NPM, tunnel en DNS?
- Waarschuwing bij een dienst zonder (of met een open) Cloudflare-inlogscherm
- Laatste inlogpogingen bij Cloudflare Access
- Verloopdatum van de certificaten
- Eigen wachtwoord, alleen thuis bereikbaar, demostand

## Installeren op ZimaOS

1. Wacht tot de GitHub Action "Docker image" groen is.
2. Zet bij GitHub het pakket `gate` op *Public* (Package settings).
3. ZimaOS: App Store, Custom Install, Import, en plak `docker-compose.yml`.
4. Open `http://<ip-van-je-server>:8197` en kies een wachtwoord.

## Cloudflare API-token

Alleen deze rechten, alles **Read**:

| Type    | Recht                    |
| ------- | ------------------------ |
| Account | Cloudflare Tunnel        |
| Account | Access: Apps and Policies |
| Account | Access: Audit Logs       |
| Zone    | Zone                     |
| Zone    | DNS                      |

Beperk het token tot je eigen account en domein.

## NPM-account

Maak een eigen gebruiker voor Gate: geen beheerder, zichtbaarheid *All items*,
*Proxy Hosts* en *Certificates* op *View Only*, zonder tweestapsverificatie.

## Goed om te weten

- Zet Gate **niet** in de tunnel. Verzoeken via Cloudflare worden geweigerd.
- Token en NPM-wachtwoord staan in `/DATA/AppData/gate/config.json`, alleen leesbaar voor de container, niet versleuteld.
- Wachtwoord kwijt: verwijder `/DATA/AppData/gate/auth.json` en herstart de container.

## Testen

    python -m unittest discover -s tests
