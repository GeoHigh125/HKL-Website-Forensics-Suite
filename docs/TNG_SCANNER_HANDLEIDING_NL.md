# HKL TNG Forensics Scanner — gebruikershandleiding

Versie 0.1.0-dev.4e.1 | zelfstandige standaardeditie | uitsluitend intern testen

## 1. Wat doet de scanner?

De scanner helpt beheerders van The Next Generation of Genealogy Sitebuilding
(TNG) bij het beoordelen van risico-indicatoren in een eigen, geautoriseerde
lokale kopie. Hij inventariseert bestanden, controleert metadata, statische
PHP-code en begrensde bestandssignaturen. De probe van grote niet-PHP-bestanden
is steekproefsgewijs. Bestanden in de bron worden niet uitgevoerd, gewijzigd,
verwijderd of geïsoleerd. Rapporten staan in de aparte scanneropslag.

Een bevinding is een aanwijzing voor handmatige controle, geen vastgesteld
malware-incident. Een afgeronde scan is geen schoonverklaring. De scanner
controleert geen volledige database, archieven, shellcode, serverlogs,
lopende processen of serverconfiguratie; ook TNG-versies en extensies buiten
de praktijktests kunnen aanvullende beoordeling vereisen.

## 2. Installatie voor een geautoriseerde interne test

- Windows 11 met PHP CLI 8.1 of nieuwer, met tokenizer, JSON, PCRE en hash.
  PHP 8.4.27 is door HKL voor deze praktijktests gebruikt.
- Een lokale browser. De scanner gebruikt 127.0.0.1 en standaard poort 8081.
- Een voldoende stabiele, lokale TNG-back-up met de volledige TNG-hoofdmap.
- Node.js 20 of hoger alleen voor de optionele binaire vervolgcontrole;
  Composer is niet vereist voor de al gebouwde zelfstandige kandidaat.
- Een door de beheerder gebouwde en gecontroleerde privé-kandidaat.

De ontwikkelaar bouwt en verifieert de kandidaat volgens
[FINAL_VALIDATION_0003e.md](FINAL_VALIDATION_0003e.md). De kandidaat is
geen downloadbare openbare release; geef hem niet aan derden zolang de
distributiebeperking geldt. Hij bevat geen TNG-software, eerdere scans of
databasebestanden. Het originele QUICKSTART.txt is ook in de kandidaat
aanwezig.

Bewaar de kandidaat in een aparte lokale map buiten de TNG-kopie en buiten
een webserverdocumentroot. Het bouwproces geeft een unieke tijdelijke map.
Voor langdurige interne tests mag een nog ongebruikte kandidaat naar een
eigen lokale opslagmap worden verplaatst, met behoud van de kandidaatnaam
en complete inhoud; voer de verificatie op die nieuwe locatie uit vóór de
eerste scan. Verplaats of wis geen gebruikte kandidaat zolang de
rapporten nog nodig zijn. Elke nieuwe build heeft een nieuwe lege opslag.

## 3. Starten en taal

Open start-tng.cmd in de kandidaatmap. De starter zoekt PHP CLI en opent de
browser na controle van zijn eigen lokale server. Optionele voorafgaande
controle in PowerShell, vanuit de kandidaatmap:

```powershell
.\start-tng.cmd -CheckOnly
.\start-tng.cmd
```

Als PHP via een Herd-wrapper wordt aangeboden en niet wordt gevonden:

```powershell
$env:HKL_PHP_BINARY = (php -r 'echo PHP_BINARY;').Trim()
.\start-tng.cmd -CheckOnly
```

Bij bezette poort:

```powershell
.\start-tng.cmd -Port 8082
```

Als de starter niet mag draaien, gebruik desgewenst de lokale PHP-route
vanuit de kandidaatmap (na verificatie):

```powershell
php -S 127.0.0.1:8081 -t public bin/standalone-router.php
```

Geen globale beveiligingsinstellingen wijzigen. Open http://127.0.0.1:8081/
of de gekozen poort. Kies Nederlands of English en bevestig met Toepassen /
Apply. De bediening en importdiagnostiek zijn tweetalig; sommige oorspronkelijke
risicobeschrijvingen en serverdiagnostiek blijven Nederlands.

## 4. Scan uitvoeren

1. Maak een stabiele lokale back-up, werk niet in een actieve website.
2. Geef het volledige absolute pad van de TNG-hoofdmap op, waar de
   TNG-bestanden begin.php, genlib.php, getperson.php en pedigree.php staan.
3. Klik Start scan. De zelfstandige editie gebruikt altijd het
   standaard TNG-profiel, niet het interne HKL-mapprofiel.
4. Wacht tot de padinventarisatie en de risicoanalyse afgerond zijn.
5. Noteer het scan-ID, TNG-versie, de risicotelling en de analysedekking.

De TNG-padgegevens bevatten geen volledige SHA-256-hashes van de bronbestanden.
Verander de TNG-kopie niet tijdens de scan of de aanvullende controle.
Een padinventaris is geen bewijs van gelijkblijvende historische bronbytes.

## 5. Rapport lezen

Beoordeel de oorspronkelijke Kritiek-, Hoog-, Middel- en Laag-meldingen,
score, indicatieve zekerheid en de onderliggende indicatoren. Neem ook
meldingen met beperkte of onvolledige analysedekking serieus.

- PHP-kandidaten afgerond: aantal volledig statisch geanalyseerde kandidaten.
- PHP onvolledig / onvolledige / mislukte records: niet volledig onderzocht.
- Steekproefsgewijze probes: grote bestanden zijn niet in hun geheel
  op alle inhoudskenmerken geïnspecteerd.
- Risicocategorieën kunnen legitieme code of toevallige binaire bytepatronen
  omvatten. Beoordeel aan de hand van betrouwbare referentiebestanden,
  locatie, versie, extensies en overige onafhankelijke aanwijzingen.

Verwijder geen bestand uitsluitend wegens een score. Algemene uitzonderingen
voor JPG, PNG en PDF zijn bewust niet toegepast.

## 6. Aanvullende binaire controle (optioneel)

In het dashboard staat een aparte sectie voor een lokaal JSON-adviesrapport.
Deze controle onderzoekt geselecteerde JPEG-, PNG- en PDF-bevindingen binnen
vaste lees- en parsergrenzen. PNG-filterrijen kunnen begrensd worden
geverifieerd; JPEG-structuur is geen volledige beelddecodering en PDF-
controle is beperkt. Extra gegevens en onbevestigde kenmerken blijven
controlepunten. De oorspronkelijke ernst en score veranderen nooit.

Na een afgeronde scan: noteer het ID; stop de server. Open PowerShell in
precies dezelfde kandidaatmap en vul het juiste scan-ID en bronpad in.

```powershell
$scanId = 'YOUR-SCAN-ID'
$scan = Join-Path (Get-Location).Path "storage\scans\$scanId"
$source = 'D:\Back-up\TNG'
$review = node bin/tng-binary-review.js export "$scan" "$source"
if ($LASTEXITCODE -eq 0) { $review }
```

Vervang beide voorbeeldwaarden. Het JSON-bestand wordt direct als UTF-8
naar een unieke tijdelijke bestandsnaam geschreven. Gebruik niet
Set-Content of een tekstpipeline voor de JSON-inhoud. Het resultaat is
het volledige bestandspad. Open desgewenst de tijdelijke map met:

```powershell
explorer.exe $env:TEMP
```

Start dezelfde kandidaat opnieuw. Open de juiste afgeronde scan met het
scan-ID. Selecteer het geëxporteerde JSON-bestand onder Aanvullende binaire
controle. De browser stuurt alleen het scan-ID naar de eigen server;
het detailrapport blijft in het tabblad. De koppeling is een controle
van opgeslagen bevindingen, niet van de authenticiteit van alle adviezen
of oude bronbytes.

- Prioriteitscontrole: eerst beoordelen, ook als de oorspronkelijke ernst laag is.
- Contextcontrole: nader beoordelen met ondersteunende begrensde context;
  de oorspronkelijke melding blijft leidend.
- Reguliere controle: overige oorspronkelijke meldingen.

Gebruik de filters en paginering. De importlimiet is 8 MiB en 10.000
bevindingen; een overschrijding wordt niet als succes gemeld.

## 7. Pauzeren, hervatten en afsluiten

Pauzeer tijdens een risicoanalyse en wacht tot de huidige batch is
bevestigd. Bewaar het scan-ID en de originele kandidaatmap. Een
niet-afgeronde inventarisatie vereist een nieuwe scan. Stop de lokale
server met Enter of Ctrl+C in de starter. Een gesloten browsertabblad
verwijdert de opgeslagen scan niet. Open via Open / hervat scan dezelfde
scan in dezelfde kandidaatmap. Selecteer het aanvullende JSON-bestand
opnieuw indien nodig; het wordt niet automatisch in de browser bewaard.

## 8. Problemen oplossen

| Melding | Controle |
| --- | --- |
| PHP niet gevonden | Stel HKL_PHP_BINARY in op het uitvoerbare php.exe-pad. |
| Poort bezet | Kies een andere lokale poort. |
| Scan-ID niet gevonden | Start de oorspronkelijke kandidaatmap, niet een nieuwe lege build. |
| wrong-scan | Vergelijk de scan-ID onder Inventarisatie met die in het JSON-rapport; exporteer voor de juiste scan. |
| reference-unavailable | Controleer of de lokale server draait en de juiste afgeronde scan beschikbaar is. |
| row-hash / utf8 / json | Exporteer opnieuw met de directe exportopdracht; bewerk het rapport niet. |
| reference-mismatch | Controleer of het oorspronkelijke opgeslagen rapport en de inventaris bij dezelfde scan horen. |
| detail-required | Gebruik het geëxporteerde detailrapport, niet de samenvatting. |
| file-limit / row-limit | De import/exportgrens is bereikt; geen versimpeld rapport als bewijs gebruiken. |
| overige foutcodes | Raadpleeg de exportdocumentatie; noteer de code en vraag de beheerder om hulp. |

## 9. Gegevens beschermen

Rapporten staan lokaal onder storage/scans/<scan-ID>/; exports in de tijdelijke
map. Zij kunnen gevoelige relatieve bestandsnamen bevatten. Bewaar ze veilig,
deel geen ruwe rapporten of persoonsgegevens zonder afzonderlijke beoordeling,
en verwijder het tijdelijke JSON-bestand als het niet meer nodig is.
Upload de kandidaat of scanopslag niet naar een webserver of publieke Git-repo.
Deze versie is uitsluitend een intern testkandidaat; openbare distributie is
geblokkeerd zolang licentie en toestemming niet bevestigd zijn.
