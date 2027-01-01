# Wijzigingen

## 3.0.0 (2027-01-01)

- Nieuw ontwerp in de opbouw van Files en Shield: een vlakke zijbalk, één kolom op elke pagina en onderdelen gescheiden door dunne lijnen
- Eigen kleur: koper, ook in het logo en de icoontjes
- Overzicht: de vier tegels staan in één smalle strook
- Versie en uitloggen staan onder in de zijbalk

## 2.1.2 (2026-12-30)

- De zijbalk is iets breder (220 in plaats van 196 pixels), gelijk aan glassOS, Shield en Files

## 2.1.1 (2026-12-29)

- Veiligheid: een onbekende naam op https krijgt niets meer. Eerder kwam daar de eerste dienst uit de lijst tevoorschijn
- Gate en Nginx sluiten netjes af als de container stopt, in plaats van na 10 seconden te worden afgebroken
- Stopt Nginx onverwacht, dan start Gate hem binnen een minuut opnieuw
- Automatisch vernieuwen wacht niet meer tot 8 minuten, waarin een nieuwe dienst vastliep. Vernieuwde certificaten worden ook ingeladen als een ander certificaat mislukt
- Mislukt het herladen van een wijziging, dan blijft de oude situatie staan
- Instellingen en hosts worden ook bij stroomuitval heel weggeschreven
- Duidelijke meldingen als Let's Encrypt niet op tijd antwoordt of een antwoord halverwege wegvalt
- Code opgeschoond

## 2.1.0 (2026-12-28)

- Certificaten downloaden: knop per certificaat op de pagina Certificaten. Het zipbestand bevat certificaat, keten en geheime sleutel. Gate vraagt daarvoor het wachtwoord en noteert de download in het logboek

## 2.0.1 (2026-12-28)

- Nieuwe dienst en Extern bereikbaar maken: één formulier van boven naar beneden met de knoppen onderaan, daaronder wat Gate gaat doen
- Ongebruikte stijlregels verwijderd

## 2.0.0 (2026-12-28)

- Nieuw uiterlijk in de stijl van glassOS: zijbalk met Overzicht, Meldingen, Certificaten, Cloudflare, Inlogpogingen, Logboek en Instellingen. De noodstop staat apart onderaan. Op een telefoon zit het menu achter een knop
- Een dienst toevoegen, bekijken, bewerken en controleren gebeurt op een eigen pagina. Vensters zijn er alleen nog voor bevestigen en voor codes
- Meldingen staan bij elkaar op één pagina, losse DNS-records op de pagina Cloudflare met een knop om ze te verwijderen
- Automatisch verversen laat ingevulde velden met rust en tekent alleen opnieuw als er iets veranderd is
- Valt de verbinding weg, dan blijft het overzicht staan met een melding. Een verlopen sessie geeft het inlogscherm
- Een wijziging kan niet dubbel worden verstuurd. Verlaat je de pagina terwijl Gate bezig is, dan volgt de uitkomst als melding
- Het venster met herstelcodes sluit alleen nog met Klaar
- Strenger beveiligingsbeleid voor de pagina. De werking van proxy, certificaten, Cloudflare en inloggen is niet gewijzigd

## 1.14.0 (2026-12-25)

- Inloggen met een passkey (Face ID, Touch ID of toegangscode), zonder wachtwoord en code. Toevoegen bij Instellingen › Passkeys, met je wachtwoord
- De knop op het inlogscherm verschijnt alleen als er voor dat adres een passkey is. Passkeys werken via een https-adres met een domeinnaam, niet via een IP-adres
- Staat in `passkeys.json` in de datamap; alleen de openbare sleutel wordt bewaard. Je wachtwoord (en 2FA) blijven gewoon werken

## 1.13.0 (2026-12-24)

- Tweestapsverificatie met een code uit een authenticator-app (bijvoorbeeld Wachtwoorden op de iPhone). Aanzetten bij Instellingen: scan de QR-code, vul de code in en bewaar de 8 herstelcodes
- Bij het inloggen vraagt Gate na het wachtwoord om de code. Een herstelcode werkt ook, één keer per code. Met "Onthoud dit apparaat 30 dagen" vraagt Gate op dat apparaat niet steeds opnieuw
- Uitzetten kan alleen met wachtwoord én een code of herstelcode. Een fout bij de code telt mee voor het limiet op mislukte pogingen
- Staat in `tfa.json` naast `auth.json`. Is dat bestand onleesbaar, dan start Gate niet in plaats van de tweede stap stilletjes over te slaan

## 1.12.1 (2026-12-23)

- Certificaten overleven nu een back-up zonder symlinks: Gate herstelt de symlinks bij het starten. Is het certificaat er echt niet meer, dan vraagt Gate het zelf opnieuw aan
- Een ontbrekend certificaat staat nu als fout bij de dienst en geeft een pushmelding. Voorheen bleef de dienst groen terwijl https niet werkte
- Weigert Nginx bij het starten één dienst, bijvoorbeeld omdat de hostnaam nog niet te vinden is, dan blijven alle andere diensten werken. Voorheen lag dan alles plat. Gate probeert de geweigerde dienst elke minuut opnieuw
- Elke nieuwe versie wordt getest met de echte Nginx in het image

## 1.12.0 (2026-12-23)

- Dienst toevoegen en bewerken: breder venster met de velden naast elkaar, zonder scrollen op een laptop of groter scherm. Protocol, websockets en certificaat staan direct in beeld, niet meer onder Meer opties
- Na een geslaagde actie toont het venster alleen het resultaat
- Vensters zijn beter leesbaar in de lichte stand

## 1.11.2 (2026-12-19)

- Logo, naam en menu staan op één lijn met de inhoud; rechte streep onder het actieve tabblad; de rijen in de lijst zijn niet meer elk een eigen kader.

## 1.11.1 (2026-12-19)

- Geen balk meer achter naam en menu.

## 1.11.0 (2026-12-19)

- Nieuwe stijl in de lijn van glassOS: zachte kleurenachtergrond, doorzichtige vlakken met ronde hoeken, zwevende menubalk, licht en donker.

## 1.10.5 (2026-12-18)

- Bereikbaarheidscontrole loopt nu via de eigen reverse proxy, dezelfde weg als een bezoeker. Geen valse meldingen meer door verschillen in https-afhandeling (zoals SSLError bij Files en MyPad)
- Reden bij uitval in gewone taal: geen verbinding met de app, app niet op tijd, tijdelijk niet beschikbaar
- Geen meldingen per dienst als de reverse proxy zelf niet draait
- docker-compose.yml en README bijgewerkt naar de standaardpoorten 80 en 443
- Code opgeruimd: ongebruikte imports weg, achtergrondtaken netjes in de app-klasse

## 1.10.4 (2026-12-18)

- Containers op het hostnetwerk staan nu ook in de lijst bij Dienst toevoegen; de poort wordt zelf ingevuld
- Voor die containers komt geen melding dat er geen toegang is

## 1.10.3 (2026-12-18)

- De melding dat een app niet reageert noemt nu de reden: geen antwoord binnen 6 seconden, verbinding geweigerd of de foutcode

## 1.10.2 (2026-12-13)

- Alle teksten nagelopen: korter, zakelijker en algemeen geformuleerd, zonder persoonlijke aanspreekvormen
- Tekst in de handleiding (README) op dezelfde manier aangepast

## 1.10.1 (2026-12-12)

- De donkere modus is veel donkerder en intenser: bijna zwarte achtergrond met een blauwe ondertoon, donkere kaarten en velden

## 1.10.0 (2026-12-12)

- Nieuw: Gate controleert elke minuut of de app achter elke proxy host echt antwoordt. Een dienst die twee rondes niet reageert, krijgt een rood bolletje met de melding sinds wanneer
- Nieuw: pushmelding "reageert niet meer" (standaard aan, uit te zetten bij Instellingen), hooguit één keer per dag per dienst

## 1.9.0 (2026-12-12)

- Nieuw: back-up en herstel bij Instellingen. Eén bestand met de instellingen en alle proxy hosts, zonder wachtwoord of Cloudflare-token
- Terugzetten controleert het bestand en de Nginx-config en draait alles terug als er iets misgaat

## 1.8.3 (2026-12-12)

- Het Apple Touch Icon en het app-icoon hebben een lichte achtergrond, een zachte tint van het logoblauw

## 1.8.2 (2026-12-11)

- Het logo en de naam in de kop zijn groter, in de buurt van mijn andere apps

## 1.8.1 (2026-12-11)

- Loginscherm: het venster is even breed als bij de andere apps en de losse titel Inloggen is weg. Versienummer en dag/nacht-schakelaar staan onder het venster. De server geeft het versienummer nu ook vóór het inloggen mee.

## 1.8.0 (2026-12-11)

- Nieuw: doorverwijzingen (301, met of zonder pad) en 404-hosts naast gewone diensten, te kiezen bij Dienst toevoegen
- De gegenereerde config blijft vooraf gecontroleerd met `nginx -t`; het doeladres wordt streng gecontroleerd
- De pagina is niet meer breder of smaller wanneer er wel of geen scrollbalk is

## 1.7.1 (2026-12-11)

- De knop Dienst toevoegen is gevuld in plaats van omlijnd, met dezelfde hoeken als de zoekbalk en de filters

## 1.7.0 (2026-12-11)

- Overzicht en Diensten zijn één pagina: statusbalk, meldingen die niet bij een dienst horen, filters met aantallen, zoekbalk en de tabel met diensten
- De vier blokken met aantallen zijn weg, de aantallen staan in de filters
- Tunnel en certificaten staan bij Instellingen. Een probleem daarmee komt nog steeds als melding op het Overzicht
- Nieuwe kleur: een middenblauw accent, met bijpassend logo, favicon, apple-touch-icon en manifest-pictogram

## 1.6.1 (2026-12-11)

- Nieuwe kleurstelling in blauwgrijs: accentkleur, logo, favicon, apple-touch-icon en het pictogram voor de manifest
- Manifest en themakleur in donkergrijs, adresbalk op een telefoon kleurt mee
- Lichte modus: neutrale blauwgrijze tinten en een lichtere achtergrond

## 1.6.0 (2026-12-11)

- Inlogvenster: logo en naam naast elkaar, gecentreerd boven het wachtwoordveld
- De demomodus en het importeren uit NPM zijn verwijderd (de voorbeeldgegevens staan nog alleen in de tests)
- Wachtwoord wijzigen: het nieuwe wachtwoord moet twee keer worden ingevuld

## 1.5.4 (2026-12-11)

- Filters links en zoekbalk rechts
- Dun paars randje bovenaan tabellen en lijsten

## 1.5.3 (2026-12-11)

- Ruimere opzet: bredere pagina, groter logo, grotere knoppen rechtsboven en meer ruimte tussen de rijen
- Voor elke dienst een bolletje: groen is in orde, oranje let op, rood een fout
- Weergave als kleine schakelaar met Auto, licht en donker

## 1.5.2 (2026-12-10)

- Kop zonder balk of lijn: logo en tabbladen links (actief tabblad onderstreept), pictogrammen rechts
- Zoekbalk met vergrootglas en de filters als één groep, allemaal even hoog en uitgelijnd met de tabel

## 1.5.1 (2026-12-10)

- De bovenbalk is één werkbalk met knoppen: links het logo, een scheidingslijn en de tabbladen, rechts verversen,
  weergave en Instellingen (tandwiel). Knoppen zijn plat en krijgen bij hover en als ze actief zijn een lichte
  achtergrond. De balk is lager en het logo kleiner

## 1.5.0 (2026-12-10)

- Eén rustige balk bovenin: links de tabbladen Overzicht, Diensten, Inlogpogingen en Logboek, rechts platte
  pictogrammen voor verversen, weergave en Instellingen (tandwiel). Op een smal scherm staat Instellingen in het menu
- De weergave is één knop die doorloopt: donker, licht, automatisch. Het pictogram toont de gekozen stand

## 1.4.1 (2026-12-10)

- De wereldbol (extern) is groen en het huisje (intern) is blauw

## 1.4.0 (2026-12-10)

- Menu, filters en de knoppen rechtsboven (verversen, weergave) zijn platte tekst: alleen hover en een streep onder
  het gekozen onderdeel, geen knopvorm
- Extern en Intern staan in de lijst als pictogram: een wereldbol of een huisje. De tekst staat in de tooltip
- Externe toegang inschakelen, stoppen en hervatten staat onder het potlood (Dienst bewerken). Een dienst zonder
  proxy host in Gate kan daar ook de externe toegang beheren. Op de regel zelf staat de wereldbol niet meer

## 1.3.1 (2026-12-10)

- Het menu bovenin en de filters (Alles, Extern, Intern, Meldingen) zijn platte tabbladen met een streep onder
  het actieve tabblad, in plaats van dikke knoppen
- De naam van een dienst in de lijst is kleiner

## 1.3.0 (2026-12-10)

- Zakelijker en compacter: de diensten staan in één tabel met kolomkoppen (Dienst, Adres, Beveiliging, Doel)
  in plaats van elke dienst in een eigen blok. Kleinere afstanden en kleinere tegels op het overzicht
- Strakkere hoeken
- Standaard donkergrijs (niet langer blauwzwart) en Gate start standaard in de donkere weergave.
  Auto en licht blijven te kiezen rechtsonder

## 1.2.0 (2026-12-10)

- De containerlijst staat niet meer standaard op het overzicht. Bij Dienst toevoegen kies je een container uit een
  lijst; naam, adres en poort worden dan ingevuld. Een container zonder toegang blijft als melding zichtbaar,
  met de knoppen Toegang instellen en Niet nodig. Containers waarvoor je de melding uitzette, staan bij Instellingen
- Per dienst staan alle acties als pictogram in de regel, altijd op dezelfde plek: wereldbol (extern bereikbaar
  maken, stoppen of hervatten), slot (toegang), potlood (bewerken), hartslag (controleren) en prullenbak
- In het toevoegscherm staan adres en poort naast elkaar. Protocol, websockets en certificaat staan onder Meer opties

## 1.1.2 (2026-12-10)

- De term "verweesd" is vervangen. Een dienst met alleen een DNS-record heet nu "Alleen DNS", en de melding zegt
  wat er aan de hand is: het DNS-record wijst naar de tunnel, maar er is geen tunnelroute voor die naam

## 1.1.1 (2026-12-10)

- Het overzicht bleef leeg zolang Gate een wildcardcertificaat aanvroeg (ongeveer een minuut). Gate houdt de
  proxy hosts daarvoor niet meer vast, dus alles blijft tijdens het aanvragen bereikbaar en bewerkbaar

## 1.1.0 (2026-12-10)

- Eén wildcardcertificaat (het domein en `*.domein`) voor alle hosts in je domein, in plaats van een certificaat per
  host. Dat is sneller, er is maar één certificaat te vernieuwen en je subdomeinen komen niet los in de openbare
  certificaatlogs. Namen buiten het domein of dieper dan één niveau houden een eigen certificaat
- Hosts die al een eigen certificaat hebben, worden bij het opstarten en na het opslaan van de instellingen
  automatisch op het wildcard gezet. De losse certificaten worden daarna verwijderd. Mislukt de aanvraag, dan
  verandert er niets
- Zet je Testcertificaten uit, dan worden eerst de hosts samengevoegd en daarna pas de testcertificaten vervangen

## 1.0.1 (2026-12-10)

- Zet je Testcertificaten uit, dan vervangt Gate de bestaande testcertificaten zelf door echte certificaten. De
  hosts blijven hetzelfde, want de certificaten houden hun naam
- Testcertificaten tellen niet meer mee voor nieuwe diensten zodra Gate niet meer op testcertificaten staat
- Een nieuwe externe dienst neemt alleen de instellingen over van een tunnelroute die naar Gate wijst
  (juiste adres en poort), niet meer van een route naar een andere reverse proxy

## 1.0.0 (2026-12-10)

Gate is nu zelf de reverse proxy en vervangt Nginx Proxy Manager. Gate gebruikt Nginx als motor.

- Eigen reverse proxy: proxy hosts aanmaken, bewerken en verwijderen. Gate schrijft de Nginx-config, controleert
  die met `nginx -t` en zet bij een fout de vorige werkende config terug
- Certificaten via Let's Encrypt met de DNS-controle van Cloudflare (certbot), automatisch vernieuwd. Geen open poort nodig
- Containers uit Docker kiezen in plaats van een adres typen. Containers zonder toegang geven een melding,
  met één knop om toegang in te stellen en een knop "Niet nodig"
- Hosts importeren uit de database van NPM (alleen lezen)
- Testopstelling naast een andere reverse proxy via GATE_HTTP_PORT en GATE_HTTPS_PORT
- Nieuw logo (hangslot met poort) en nieuwe huisstijl
- Verwijderd: koppeling met de NPM-API en de instellingen voor een NPM-account
- De demostand toont ook containers

## 0.7.0 (2026-11-30)

- Een dienst waarvan de externe toegang is gestopt, staat weer bij Intern
- Pushmeldingen: geweigerde inlog, tunnel niet verbonden, dienst extern zonder beveiliging, certificaat verloopt
  en optioneel geslaagde inlog

## 0.6.5 (2026-11-30)

- Duidelijkere termen: externe toegang stoppen, hervatten en inschakelen (intern blijft een dienst werken)

## 0.6.4 (2026-11-29)

- Bij bewerken staat het huidige certificaat in de lijst en is het geselecteerd
- Breed scherm: elke dienst in kolommen (naam, status, domein, beveiliging, adres)
- Opengeklapt staan status van NPM, Tunnel en DNS en de knoppen op één regel

## 0.6.3 (2026-11-29)

- “Inlogscherm” heet nu “Toegang”: Toegang instellen en Toegang wijzigen
- Zakelijkere termen, zoals Extern, Intern, Uitschakelen, Meldingen en Noodstop
- Tweede regel per dienst met inlog, IP-adres en poort; op brede schermen ook de naam

## 0.6.2 (2026-11-29)

- Overzicht laadt sneller: alles wordt tegelijk opgehaald
- Na een minuut zie je meteen de laatste gegevens, terwijl Gate op de achtergrond bijwerkt
- De controleknop laat het overzicht niet meer opnieuw laden

## 0.6.1 (2026-11-29)

- Rustigere lijst: één regel per dienst, met potloodje, controle en prullenbak
- Adres, poort, aan of uit en inlogscherm staan achter een tik op de dienst
- NPM, Tunnel en DNS vallen alleen op als er iets mis is

## 0.6.0 (2026-11-29)

- Bestaande dienst bewerken: poort, IP-adres, http of https, websockets en certificaat
- Bij een nieuw inlogscherm een bestaande lijst uit Cloudflare kiezen
- Controleknop per dienst
- Logboek van wijzigingen
- Noodknop: alles van buiten uit en later weer aan
- Potloodje bewerkt de dienst, het slotje het inlogscherm

## 0.5.2 (2026-11-29)

- Kleinere knop voor dienst toevoegen, naast het zoekveld

## 0.5.1 (2026-11-29)

- Statusmelding op het overzicht is nu een kleine regel

## 0.5.0 (2026-11-29)

- Overzichten als compacte lijst onder elkaar in plaats van kolommen
- Potloodje voor het inlogscherm en prullenbakje voor verwijderen
- Bij dienst toevoegen zelf een certificaat kiezen, of geen (alleen thuis)

## 0.4.1 (2026-11-29)

- Nachtmodus in neutraal zwart en donkergrijs
- Letterblok bij elke dienst weggehaald

## 0.4.0 (2026-11-29)

- Dienst toevoegen voor alleen thuis (alleen een proxy host in NPM)
- Van buiten bereikbaar is nu een vinkje dat standaard uit staat

## 0.3.0 (2026-11-29)

- Inlogscherm maken, wie erin mag en hoe lang iemand ingelogd blijft aanpassen, en weghalen
- Bij een dienst toevoegen meteen een inlogscherm maken
- Het Cloudflare-token heeft nu Access: Apps and Policies op Edit nodig

## 0.2.0 (2026-11-29)

- Dienst toevoegen, uitzetten, aanzetten en verwijderen
- Iemand overal uitloggen
- Bevestiging per actie, terugdraaien als toevoegen of aanzetten mislukt

## 0.1.1 (2026-11-29)

- Standaardpoort is nu 8197

## 0.1.0 (2026-11-29)

- Eerste versie, fase 1: alleen kijken
- Tunnelstatus, diensten (NPM, tunnel, DNS), inlogscherm-controle, inlogpogingen en certificaten
- Eigen inlog, alleen thuis bereikbaar, demostand
