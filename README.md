# Gate

Reverse proxy, certificaten en Cloudflare in gewone taal. Gate gebruikt Nginx als motor en is alleen via het
lokale netwerk bereikbaar. Het vervangt Nginx Proxy Manager.

## Wat zit erin

### Een dienst toevoegen in een paar klikken

- Kies een draaiende container uit de lijst. Naam, adres en poort worden uit Docker overgenomen
- Certificaat: automatisch, een bestaand certificaat of geen (alleen intern)
- Vinkje voor extern bereikbaar: Gate maakt dan ook het DNS-record en de tunnelroute
- Een container die draait zonder toegang geeft een melding. Met "Niet nodig" haal je die melding weg

### Reverse proxy (Nginx)

- Proxy hosts met http of https naar de app, websockets, en eigen certificaat per naam
- Elke wijziging wordt eerst met `nginx -t` gecontroleerd. Keurt Nginx de config af, dan blijft de vorige config actief
- Ongeldige namen, adressen en poorten worden geweigerd voordat ze in de config komen
- Onbekende namen krijgen geen antwoord

### Certificaten

- Let's Encrypt met de DNS-controle van Cloudflare (certbot). Er hoeft geen poort open te staan
- Automatisch vernieuwen, één keer per dag gecontroleerd
- Optie voor testcertificaten (Let's Encrypt staging), handig tijdens het testen

### Cloudflare

- Tunnel, DNS en Cloudflare Access (inlogschermen) bekijken en beheren, altijd na bevestiging
- Waarschuwing bij een dienst zonder (of met een open) toegangscontrole
- Externe toegang per dienst stoppen en hervatten, noodstop voor alles
- Controleknop per dienst, logboek van alle wijzigingen, pushmeldingen
- Zonder volledige toegangscontrole zet Gate niets open, tenzij je dat apart aanvinkt.
  Mislukt een stap, dan draait Gate de eerdere stappen terug. Bestaande proxy hosts en DNS-records worden niet overschreven

### Importeren uit NPM

Koppel de datamap van NPM alleen-lezen aan Gate (zie de compose). Daarna staat bij Instellingen een knop
om de proxy hosts over te nemen. Namen buiten je domein en namen die al bestaan worden overgeslagen.
Certificaten worden opnieuw aangevraagd.

## Installeren op ZimaOS

1. Wacht tot de GitHub Action "Docker image" groen is en zet bij GitHub het pakket `gate` op *Public*.
2. ZimaOS: App Store, Custom Install, Import, en plak `docker-compose.yml`.
3. Open `http://<ip-van-je-server>:8197` en kies een wachtwoord.
4. Vul bij Instellingen je domein, het Cloudflare-token, het IP-adres van je server en een e-mailadres voor certificaten in.

### Eerst testen naast je oude reverse proxy

De compose staat standaard op de poorten 8081 en 8444, zodat hij niets raakt van wat nu draait. De waarden
GATE_HTTP_PORT en GATE_HTTPS_PORT moeten gelijk zijn aan die poorten. Een testdienst bereik je met
`curl --resolve naam.voorbeeld.nl:8444:<ip> https://naam.voorbeeld.nl:8444/`.

### Overstappen

1. Importeer je hosts en controleer ze.
2. Zet je oude reverse proxy stil.
3. Zet in de compose de poorten op `80:80` en `443:443`, haal GATE_HTTP_PORT en GATE_HTTPS_PORT weg en start Gate opnieuw.
4. Gaat er iets mis: zet Gate stil en start de oude reverse proxy weer. Er is niets van de oude opzet gewijzigd.

## Cloudflare API-token

| Type    | Recht                     | Niveau |
| ------- | ------------------------- | ------ |
| Account | Cloudflare Tunnel         | Edit   |
| Account | Access: Apps and Policies | Edit   |
| Account | Access: Audit Logs        | Read   |
| Account | Access: Organizations     | Revoke |
| Zone    | Zone                      | Read   |
| Zone    | DNS                       | Edit   |

Beperk het token tot je eigen account en domein. Het recht Zone DNS Edit is ook nodig voor de certificaten.

## Goed om te weten

- Zet Gate **niet** in de tunnel. Verzoeken via Cloudflare worden geweigerd.
- Gate leest Docker via `/var/run/docker.sock` en gebruikt alleen de lijst met containers. Een koppeling met
  de Docker-socket geeft in principe veel macht, ook als je hem als alleen-lezen koppelt. Laat daarom alleen Gate zelf
  er bij, en houd Gate lokaal.
- Token en wachtwoord staan in `/DATA/AppData/gate`, alleen leesbaar voor de container, niet versleuteld.
  Certificaten staan in `/DATA/AppData/gate/letsencrypt`. Maak een back-up van deze map.
- Wachtwoord kwijt: verwijder `/DATA/AppData/gate/auth.json` en herstart de container.
- Draait Nginx niet, meestal omdat poort 80 of 443 bezet is, dan meldt Gate dat bovenaan het overzicht.

## Testen

    python -m unittest discover -s tests
