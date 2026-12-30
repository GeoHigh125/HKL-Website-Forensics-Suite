# Commit 0003e — Bestand 3: Standalone Dashboard & Starter

## Status

Ontwikkelstap, geen openbare release. De planning van bestand 1 blijft
export_enabled=false. De bestaande HKL- en MediaWiki-dashboardcode is niet
gewijzigd. De nieuwe bestanden staan onder distribution/tng/standalone als
templates voor de latere releasebuilder. De tijdelijke preview is uitsluitend
voor de eigen ontwikkeltest.

## Functionaliteit

- HKL TNG Forensics Scanner: eigen startpagina zonder platformwisselaar of
  interne HKL-keuze. Hergebruik van de bestaande gedeelde dashboard-CSS.
- Nederlands/Engels via vaste taalkeuze. Alle bediening, voortgang, tabelkoppen,
  ernstlabels en presentatie van getallen hebben beide varianten. De originele
  detectieredenen, indicatoren, categoriecodes en serverdiagnostiek worden niet
  door het dashboard vertaald. Ze blijven voorlopig in de oorspronkelijke
  taal; de Engelstalige weergave licht dit toe.
- De runner start alleen een standaard-TNG-scan en weigert een voortgangs-
  antwoord zonder correcte standaardpolicy. Pauze, hervatten, filteren,
  rapportpaginering en aparte browseropslag voor alleen het laatste standaard-
  scan-ID. Scanpaden worden niet in localStorage opgeslagen.
- Toegang alleen via lokale PHP cli-server, met de bestaande Host/loopback-
  en JSON-POST-controles. De router levert alleen de expliciete openbare
  routes en assets; opslag, interne app-code en overige paden zijn geen
  openbare routes. Geen CORS of externe assets.
- Windows-starter zoekt een echte php.exe, zo nodig door de bestaande lokale
  PHP PATH-wrapper (bijv. Herd) naar PHP_BINARY te vragen. Expliciete override:
  HKL_PHP_BINARY. Voert CLI-preflight uit voor PHP 8.1+, policy en opslag.
  Geen automatische PHP-installatie of downloads.
- De starter gebruikt standaard 127.0.0.1:8081, weigert een bezette poort
  en verifieert de eigen PHP-server met een willekeurige lokale healthwaarde
  voordat hij de browser opent. De healthwaarde is geen authenticatie.
  Bij normaal afsluiten stopt alleen het door de starter gemaakte proces.
  Bij geforceerd afsluiten van een terminal moet de gebruiker zo nodig
  verifiëren dat zijn PHP-server niet meer draait.
- PowerShell RemoteSigned is beperkt tot het startproces (geen globale
  wijziging). Respecteer eventuele organisatiepolicy. De lokale scanner
  is voor één vertrouwde lokale gebruiker bedoeld, niet voor een netwerk.
- QUICKSTART.txt bevat korte Nederlandse en Engelstalige eindgebruikers-
  instructies; formele release-instructies volgen in stap 4/5.

## Installatie in ontwikkelproject

Pak het ZIP-bestand uit in D:\Development\HKL-Website-Forensics-Suite met
behoud van alle submappen. Het pakket voegt 16 bestanden toe en vervangt
geen bestaande suitebestanden.

## Test A — Browserlogica

    node --test tests/TNGStandaloneBrowserRegression.js

Verwacht: 13/13 geslaagd. Test beide talen en browser-scriptvolgorde
in een gesimuleerde DOM; dit is geen echte browser-rendering.

## Test B — Werkelijke lokale PHP/HTTP-test

    php -d memory_limit=128M tests/TNGStandaloneHttpRegression.php

Verwacht: 7/7 geslaagd. Maakt een verse tijdelijke preview, gebruikt een
synthetische TNG-kopie (zes PHP-bestanden), start een eigen PHP CLI-server op
een vrije loopbackpoort en test preflight, health, beide talen, statische
assets, verboden routes, Host en Origin, profielafwijzing, starten, batch,
hervatten en rapport. Verwijdert daarna uitsluitend de eigen tijdelijke
fixtures en stopt de zelf gestarte server.

## Test C — Handmatige preview op Windows

1. Stop voor de duidelijkheid een eventuele bestaande PHP-ontwikkelserver.
2. Gebruik de volgende opdrachten vanuit de ontwikkelprojectmap.

    $preview = (php bin/tng-standalone-preview.php --path-only).Trim()
    $preview

   De opdracht geeft een nieuw pad naar een geïsoleerde tijdelijke map.
   Bij een fout: stop; controleer de foutmelding en voer stap 2 opnieuw uit.
   De preview bevat een expliciete bronselectie, vaste standaardpolicy,
   een eenvoudige nieuwe testautoloader en lege opslag, geen echte
   websitebestanden, eerdere rapporten, bestaande vendor of Git-geschiedenis.
   De previewbuilder maakt geen release-ZIP of publieke distributie.

3. Test PHP-detectie en de packagepreflight zonder een server te starten.

    & (Join-Path $preview 'start-tng.cmd') -CheckOnly

4. Start de preview met dezelfde map.

    & (Join-Path $preview 'start-tng.cmd')

   De browser opent op http://127.0.0.1:8081/. Als een andere server deze
   poort bezet, wordt geen browser geopend. Kies dan een andere poort:

    & (Join-Path $preview 'start-tng.cmd') -Port 8082

   Als Herd niet via PATH wordt gevonden, bijvoorbeeld:

    $env:HKL_PHP_BINARY = (php -r 'echo PHP_BINARY;').Trim()

   De starter heeft geen globale installaties of systeemwijzigingen nodig.
   Als PowerShell door downloadmarkering of organisatiepolicy is beperkt,
   gebruik dan desgewenst de handmatige lokale PHP-opdracht uit QUICKSTART.txt
   vanuit de previewmap. Verlaag geen globale beveiligingsinstellingen.

5. Controleer:
   - Alleen TNG-dashboard zichtbaar; geen MediaWiki of HKL-profielkeuzes.
   - Nederlands en English met Toepassen/Apply.
   - Scanpad is breed, scan-ID en pauze/hervat beschikbaar.
   - Optioneel: scan uitsluitend een eigen stabiele lokale TNG-kopie met
     standaardprofiel. Controleer dat de rapportage de analysedekking vermeldt.
   - De taalwissel is uitgeschakeld tijdens batchverwerking. Na wissel
     kan een eerdere scan met hetzelfde scan-ID opnieuw worden geopend.

6. Pauzeer eerst de scan wanneer die nog bezig is. Druk in de starter op
   Enter of Ctrl+C. Bewaar $preview als je later dezelfde scan wilt openen.
   Een nieuw uitgevoerde preview-opdracht genereert een nieuwe lege map.
   De browser kan nog een eerder scan-ID van dezelfde localhostpoort tonen;
   dat is geen automatische import of scan. Gebruik het juiste ID en de juiste
   previewmap. Verwijder de eigen previewmap pas als de rapporten niet meer
   nodig zijn. Er is geen automatische verwijdering van echte scanrapporten.

## Validatie vóór levering

- JavaScript-syntaxis: geslaagd.
- Nieuwe Node-regressietests: 13/13 geslaagd.
- Node-regressies voor bestanden 1, 2 en 3 samen: 35/35 geslaagd
  (inclusief symlinkfixture op Linux).
- Hier geen PHP-runtime of Windows PowerShell-runtime beschikbaar. PHP-
  syntaxis, HTTP-regressie, werkelijke browserweergave en Windows-launcher
  moeten nog op de ontwikkelcomputer worden gevalideerd. Geen echte PHP-
  scan of browserstart in deze omgeving geclaimd.
- Bestand 2 is door HKL lokaal gevalideerd (beide nieuwe tests geslaagd en
  470/476 bestaande regressietests, 6 OS-afhankelijke skips, 0 mislukt).
- Geen wijzigingen in de bestaande scanner-engine, GitHub of echte websites.

## Volgende stap: Clean Release Builder

De voorlopige profielcatalogus uit bestand 1 moet in stap 4 worden
vervangen door de beoordeelde definitieve allowlist, met standaardpolicy-
variant, standalone templates, schone autoloading en lege opslag. Geen
app/Internal, HKL-specifieke regels, ontwikkeltests, historische rapporten,
websitebestanden, Git-geschiedenis of bestaande vendor-cache in het release-
pakket. De previewhulp is een ontwikkeltest en hoort niet in eindgebruikers-
distributie. De distributietoestemming/licentie is nog niet bevestigd.
