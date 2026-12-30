# Commit 0003d – Bestand 6: Dashboard & Platform Selection

Dit updatepakket wordt bovenop Bestand 1 t/m 5 geïnstalleerd. Het verandert
geen detectieregels, batchlogica of bestaande MediaWiki JavaScript/API.
De enige bestaande projectfile die verandert is `public/index.php`: een
platformnavigatie boven het bestaande MediaWiki-dashboard. Deze file is
gebaseerd op commit `3c9bdce`. Indien je sinds die commit zelf wijzigingen
aan de index hebt gemaakt, voeg uitsluitend het nieuwe navigatieblok uit
de pakketversie toe tussen `</header>` en `<main>`.

## Installeren (Windows, PowerShell in VS Code)

1. Stop de lokale server met Ctrl+C.
2. Controleer `git diff -- public/index.php`. Bewaar een kopie als er
   eigen wijzigingen zijn. Pak de ZIP uit in
   `D:\Development\HKL-Website-Forensics-Suite` (niet in een extra submap).
3. Controleer dat de nieuwe bestanden zich in `app`, `public`, `tests` en
   `docs` bevinden. Geen scanmappen of gebruikersgegevens in de ZIP.
4. Voer de tests uit:

```powershell
php -l public/index.php
php -l public/tng.php
php -l public/tng-api.php
php -l app/Http/Controllers/TNGDashboardController.php
php -d memory_limit=128M tests/TNGDashboardRegression.php
php -d memory_limit=128M tests/TNGBatchRiskRegression.php
```

Als Node.js al geïnstalleerd is (optioneel voor de gebruiker):

```powershell
node --test tests/TNGDashboardBrowserRegression.js
```

De JavaScript-regressie gebruikt een gesimuleerde API en DOM, geen live
browser of PHP-server. Verwacht 16 PHP-tests voor de nieuwe API en 12
JavaScript-tests. PHP-tests zijn hier voorbereid maar niet uitgevoerd,
omdat de bouwomgeving geen PHP-runtime heeft.

5. Start de lokale PHP-server opnieuw:

```powershell
php -d memory_limit=128M -S 127.0.0.1:8080 -t public
```

6. Open http://127.0.0.1:8080/ en gebruik Ctrl+F5. Kies TNG.

## Praktijkcontrole (op bestaande rapporten, daarna nieuwe scan)

- Open eerst het bestaande scan-ID uit Bestand 5:
  `HKL-TNG-20261230-053120-60dc2266af` (of het juiste ID op jouw machine).
  Dit opent een afgerond rapport zonder een nieuwe scan te maken.
- Verwacht 9.847 bestanden, 1.199 afgeronde PHP-kandidaten, 158 bevindingen
  (0 kritiek, 5 hoog, 15 middel, 138 laag), 1.930 steekproeven en beperkte
  analysedekking bij exact dezelfde bron en instellingen.
- Kies het filter Hoog: verwacht 5 items. Kies Alle ernstniveaus en blader
  naar de volgende pagina en terug. Het volledige rapport blijft lokaal
  beschikbaar als JSONL; de browser laadt maximaal 25 rijen per verzoek
  (de API kan bij grote bevindingen een kleinere pagina retourneren).
- Start een nieuwe scan met het pad
  `E:\back_HKL_Public_2026-07-07\historischekringlosser.nl\public_html\genealogie`.
  Kies HKL als mapprofiel en laat historische HKL-incidentindicatoren uit.
- Klik tijdens de risicoanalyse op Pauzeer na huidige batch. Wacht tot
  de pauze bevestigd is. Noteer het scan-ID en aantal verwerkte records.
  Open/hervat dezelfde scan. Herhaal eventueel na sluiten/heropenen van
  het tabblad. Controleer de eindtelling en vergelijk beide rapporten.
- Controleer MediaWiki: klik bovenaan MediaWiki en start daar een scan
  zoals voorheen. De oude API en scripts zijn niet gewijzigd.

## Werking en beperkingen

- Productiehosting is niet ondersteund: start uitsluitend de lokale
  developmentserver op 127.0.0.1. De nieuwe TNG-route controleert
  loopback, Host, JSON POST, custom requestheader en browser-origin;
  dit is geen authenticatie voor een gedeelde of publieke server.
- Inventarisatie is één synchrone aanvraag (onbepaalde voortgang). De
  risicoanalyse wordt in batches verwerkt; pauzeren gebeurt pas na een
  bevestigde batch. Browsersleep, afsluiten of netwerkinstoring kunnen
  de verwerking onderbreken. Hervat met hetzelfde ID en dezelfde bron.
- Een onderbroken inventarisatie zonder voltooid manifest is niet
  hervatbaar: maak dan een nieuwe scan. Bij verlies van een batchantwoord
  gebruikt hervatten het laatst vastgelegde checkpoint.
- Alleen het laatste scan-ID wordt optioneel in browseropslag onthouden;
  geen bronpad, bevindingen of wachtwoorden. Handmatig openen blijft
  mogelijk wanneer browseropslag uitstaat.
- Profielen worden gekozen bij de start en zijn daarna vastgelegd in het
  manifest. De API accepteert bij batchverwerking geen profieloverride.
- De bron mag tijdens de scan niet wijzigen. De padinventaris bevat geen
  volledige bronhashes. Grote niet-PHP-bestanden worden steekproefsgewijs
  gecontroleerd; 100% voortgang is geen bewijs dat een site malwarevrij is.
- Geen automatische cleanup, quarantaine, database- of serveranalyse.
  Scanrapporten horen niet in Git. Controleer dat `storage/scans/*` wordt
  genegeerd (met uitzondering van een eventuele `.gitkeep`).
- Eindvalidatie en Git-commit volgen in Bestand 7.
