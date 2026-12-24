# Gate

Reverse proxy, certificaten en Cloudflare in gewone taal. Gate gebruikt Nginx als motor en is alleen via het
lokale netwerk bereikbaar. Het vervangt Nginx Proxy Manager.

## Wat zit erin

### Een dienst toevoegen in een paar klikken

- Kies een draaiende container uit de lijst. Naam, adres en poort worden uit Docker overgenomen
- Certificaat: automatisch, een bestaand certificaat of geen (alleen intern)
- Vinkje voor extern bereikbaar: Gate maakt dan ook het DNS-record en de tunnelroute
- Een container die draait zonder toegang geeft een melding. Met "Niet nodig" verdwijnt die melding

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
- Zonder volledige toegangscontrole zet Gate niets open, tenzij dit apart wordt aangevinkt.
  Mislukt een stap, dan draait Gate de eerdere stappen terug. Bestaande proxy hosts en DNS-records worden niet overschreven

## Installeren

1. Wacht tot de GitHub Action "Docker image" groen is en zet bij GitHub het pakket `gate` op *Public*.
2. Start `docker-compose.yml` met Docker Compose (of via Custom Install in ZimaOS). Poort 80 en 443 moeten vrij zijn.
3. Open `http://<ip-van-de-server>:8197` en kies een wachtwoord.
4. Vul bij Instellingen het domein, het Cloudflare-token, het IP-adres van de server en een e-mailadres voor certificaten in.

## Cloudflare API-token

| Type    | Recht                     | Niveau |
| ------- | ------------------------- | ------ |
| Account | Cloudflare Tunnel         | Edit   |
| Account | Access: Apps and Policies | Edit   |
| Account | Access: Audit Logs        | Read   |
| Account | Access: Organizations     | Revoke |
| Zone    | Zone                      | Read   |
| Zone    | DNS                       | Edit   |

Beperk het token tot het eigen account en domein. Het recht Zone DNS Edit is ook nodig voor de certificaten.

## Goed om te weten

- Zet Gate **niet** in de tunnel. Verzoeken via Cloudflare worden geweigerd.
- Gate leest Docker via `/var/run/docker.sock` en gebruikt alleen de lijst met containers. Een koppeling met
  de Docker-socket geeft in principe veel macht, ook als deze alleen-lezen is gekoppeld. Geef daarom alleen Gate zelf
  toegang en houd Gate lokaal.
- Token en wachtwoord staan in `/DATA/AppData/gate`, alleen leesbaar voor de container, niet versleuteld.
  Certificaten staan in `/DATA/AppData/gate/letsencrypt`. Maak een back-up van deze map.
- Wachtwoord kwijt: verwijder `/DATA/AppData/gate/auth.json` en herstart de container.
- Tweestapsverificatie aan, maar geen telefoon en geen herstelcodes meer: verwijder `/DATA/AppData/gate/tfa.json` en herstart de container. Daarna kun je 2FA opnieuw aanzetten.
- Draait Nginx niet, meestal omdat poort 80 of 443 bezet is, dan meldt Gate dat bovenaan het overzicht.

## Testen

    python -m unittest discover -s tests
