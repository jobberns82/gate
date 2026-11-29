# Gate

Wat is extern bereikbaar? Cloudflare-tunnel en Nginx Proxy Manager in gewone taal.

## Wat zit erin

### Bekijken

- Status van de tunnel
- Per dienst: staat hij goed in NPM, tunnel en DNS?
- Waarschuwing bij een dienst zonder (of met een open) Cloudflare-toegangscontrole
- Laatste inlogpogingen bij Cloudflare Access
- Verloopdatum van de certificaten
- Eigen wachtwoord, alleen via het lokale netwerk bereikbaar, demomodus

### Beheren (altijd na bevestiging)

- Interne dienst toevoegen: alleen een proxy host in NPM (de interne DNS regel je zelf)
- Certificaat zelf kiezen uit NPM, automatisch, of geen (alleen intern)
- Externe dienst: proxy host, DNS-record en tunnelroute in één keer
- Externe toegang per dienst stoppen en hervatten (alleen de tunnelroute)
- Dienst verwijderen (typ de naam ter bevestiging)
- Sessies intrekken bij Cloudflare Access
- Eén regel per dienst; tik erop voor de details
- Dienst bewerken in NPM (alleen de gewijzigde velden)
- Bestaande lijst uit Cloudflare kiezen bij nieuwe toegangscontrole
- Controleknop per dienst: app, NPM, tunnel, DNS en toegang (verandert niets)
- Pushmeldingen (web push, via https): geweigerde inlog, tunnel niet verbonden, dienst extern zonder
  beveiliging, certificaat verloopt, en optioneel geslaagde inlog
- Logboek (`logboek.json`, de laatste 300 wijzigingen)
- Noodstop: verwijdert alle tunnelroutes van je domein en herstelt ze later (`noodstop.json`).
  Andere domeinen in de tunnel en DNS-records die niet via de tunnel lopen blijven staan.
- Toegang per dienst: maken, e-mailadressen en sessieduur aanpassen, verwijderen (typ de naam)
- Gate past alleen toegangscontrole aan met één regel op e-mailadres. Andere pas je in Cloudflare aan.

Zonder volledige toegangscontrole zet Gate niets open, tenzij je dat apart aanvinkt.
Mislukt een stap bij toevoegen of hervatten, dan draait Gate de eerdere stappen terug.
Bestaande proxy hosts en andere DNS-records worden niet overschreven.

## Installeren op ZimaOS

1. Wacht tot de GitHub Action "Docker image" groen is.
2. Zet bij GitHub het pakket `gate` op *Public* (Package settings).
3. ZimaOS: App Store, Custom Install, Import, en plak `docker-compose.yml`.
4. Open `http://<ip-van-je-server>:8197` en kies een wachtwoord.

## Cloudflare API-token

| Type    | Recht                     | Niveau |
| ------- | ------------------------- | ------ |
| Account | Cloudflare Tunnel         | Edit   |
| Account | Access: Apps and Policies | Edit   |
| Account | Access: Audit Logs        | Read   |
| Account | Access: Organizations     | Revoke |
| Zone    | Zone                      | Read   |
| Zone    | DNS                       | Edit   |

Beperk het token tot je eigen account en domein. Wil je alleen kijken, zet dan alles op Read.

## NPM-account

Maak een eigen gebruiker voor Gate: geen beheerder, zichtbaarheid *All Items*,
*Proxy Hosts* op *Manage*, *Certificates* op *View Only*, zonder tweestapsverificatie.
Wil je alleen kijken, zet *Proxy Hosts* dan op *View Only*.

## Goed om te weten

- Zet Gate **niet** in de tunnel. Verzoeken via Cloudflare worden geweigerd.
- Token en NPM-wachtwoord staan in `/DATA/AppData/gate/config.json`, alleen leesbaar voor de container, niet versleuteld.
- Wachtwoord kwijt: verwijder `/DATA/AppData/gate/auth.json` en herstart de container.

## Testen

    python -m unittest discover -s tests
