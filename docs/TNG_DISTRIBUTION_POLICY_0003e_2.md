# Commit 0003e – Bestand 2: Standard TNG Policy & HKL Isolation

## Doel

De intern gebruikte scanner en de beoogde deelbare TNG-editie scheiden zonder
een tweede detectie-engine te onderhouden. Dit is een ontwikkelpakket, geen
publieke distributie. De export blijft geblokkeerd.

## Architectuur

- app/Core/Distribution/TNGDistributionPolicy.php bevat de vaste ontwikkelpolicy.
  STANDARD_ONLY is hier false. Dit behoudt de bestaande HKL-opties, MediaWiki-
  analysecontext en eerdere scanmanifesten in de ontwikkelomgeving.
- distribution/tng/variants/TNGDistributionPolicy.php.dist is dezelfde klasse
  met alleen STANDARD_ONLY = true. De latere gecontroleerde releasebuilder
  installeert deze variant onder het normale klassepad in de schone build.
  **Niet** handmatig over de ontwikkelpolicy heen kopiëren.
- app/Internal/HklInternalProfile.php bevat de voorheen verspreide eigen
  mapdefinities, historische tekstindicatoren en incidentnaamregels. Hun
  bestaande scores en meldingslabels zijn zoveel mogelijk letterlijk behouden.
  De klasse en de ontwikkelregressies horen nooit in de publieke release.
- De standaardeditie weigert custom profielen en historische incidentopties
  zowel op API- en CLI-niveau als in de inventaris en detectorconstructors.
  Het dashboard toont in de standaardeditie alleen standaard-TNG; de huidige
  JavaScript-ID's blijven bestaan. De zelfstandige navigatie volgt bij stap 3.
- Zelfde generieke metadata- en bronanalyse; de standaardeditie vereist een
  expliciete TNG-context, geen historische indicatoren, geen scoreverlaging
  via het MediaWiki-padprofiel en de bestaande uploadkalibratie. Ook de
  afzonderlijke worker weigert een ontbrekende of ongeschikte context vóór
  bronlezing. De begrensde fallback behoudt de generieke indicatoren.
- Standaardeditie accepteert alleen TNG-manifesten én risico-checkpoints met
  map_profile = standard, include_hkl_iocs = false en een expliciet
  distribution_policy = tng-standard-v1. Init, status, batch, hervatten en
  rapportpagina's gebruiken dezelfde controle. Oudere suite-rapporten, ook met
  standaardprofiel, worden niet geïmporteerd in de standalone editie. Start
  daar een frisse scan. Ontwikkelmodus blijft eerdere scans kunnen openen.
- De standaardeditie accepteert alleen absolute lokale-padsyntaxis, geen URL,
  UNC-pad of relatieve bronpad. Dit is geen bewijs dat een gemount volume of
  gekoppelde stationsletter fysiek lokaal is; gebruik een stabiele lokale
  kopie en houd de scanopslag apart.
- De bestaande lokale API-controles (loopback/Host/Origin/custom header) blijven
  intact. De zelfstandige starter en distributieconfiguratie volgen later.

Een vast buildprofiel is geen beveiligingsgrens tegen iemand die de PHP-code
of opgeslagen manifesten zelf kan wijzigen. Het scanpolicy-veld ondersteunt
scheiding van normale scanopslag, is geen cryptografische herkomstverklaring.
De releasebuilder moet naast de vaste variant de juiste bestanden, lege
opslag en de afwezigheid van interne gegevens onafhankelijk controleren.
De performance-vergelijkings-CLI uit bestand 1 blijft vooralsnog een
ontwikkelhulpmiddel: zijn toegang tot opgeslagen rapporten moet eerst worden
beoordeeld voordat opname in een eindgebruikerspakket wordt overwogen.
De broninventaris van bestand 1 is een referentiecheck, geen definitieve
release-allowlist. De nieuwe policyklasse en de bekende gewijzigde bronnen
worden bij de releasebuilder in stap 4 verwerkt; export blijft uit.

## Installatie

Pak het ZIP in D:\Development\HKL-Website-Forensics-Suite uit, met behoud van
de submappen. Er zijn 12 vervangende bestanden en 6 nieuwe bestanden.
De normale ontwikkelpolicy blijft false; overschrijf die niet met de .dist.
De Composer PSR-4 autoloading voor HKL\Forensics\ wijst al naar app/.
Bij een geoptimaliseerde/verouderde autoloader: composer dump-autoload.

## Testvolgorde

Stop eerst een eventueel lopende ontwikkelserver met Ctrl+C; de tests gebruiken
geen webserver en geen echte website.

    node --test tests/TNGDistributionIsolationRegression.js
    php -d memory_limit=128M tests/TNGDistributionPolicyRegression.php

De eerste testgroep controleert statisch de gelijkheid van beide policy-
varianten, scheiding van concrete interne regelwaarden, inschakelpunten in de
routes, manifest- en checkpointcontrole, contextvalidatie en het dashboard.
De tweede maakt uitsluitend tijdelijke synthetische fixtures. De huidige
ontwikkelmodus wordt gecontroleerd en voor het standaardprofiel wordt een
aparte tijdelijke minimale scanner opgebouwd met expliciete bestanden,
testautoloader en de .dist-policy, zonder intern profiel of bestaande
rapporten. De test start ook CLI- en worker-subprocessen en oefent de
API-controller; geen gescande broncode wordt uitgevoerd. Na afloop worden de
fixtures verwijderd.

Verwacht bij succes:
- Node: 6/6 geslaagd.
- PHP: Standaardfixture: 13/13 geslaagd; 0 overgeslagen; 0 mislukt.
- PHP: Ontwikkelprofiel + fixturetest: 5/5 geslaagd; 0 overgeslagen; 0 mislukt.
  De vijfde ontwikkeltest omvat de 13 fixturetests; deze totalen dus niet
  als 18 onafhankelijke regressies optellen.

Controleer daarna de volledige bestaande regressies:

    node bin/validate-release.js

Het bestaande validatiescript draagt nog de titel Commit 0003d en neemt
mogelijk de nieuwe testgroepen niet automatisch op. Daarom de twee
afzonderlijke opdrachten hierboven eerst uitvoeren. Zoals eerder kunnen
tests voor symlinks op Windows worden overgeslagen.

Het oorspronkelijke bin/tng-distribution-check.js uit bestand 1 vergelijkt
bewust met de ongewijzigde referentiecommit 9bb509b; het zal nu de door
bestand 2 gewijzigde bronkandidaten als herbeoordeling markeren. Dat is
verwacht en geen reden om die wijzigingen terug te draaien. Bij stap 4
maken we een actuele, goedgekeurde release-allowlist.

## Werkelijk uitgevoerde validatie vóór levering

- Ontwikkelbronbestanden vergeleken met GitHub-referentiecommit 9bb509b
  (Git-blobhash na LF-normalisatie): de gebruikte baselines kwamen overeen.
- Node-syntaxiscontrole en statische isolatie-regressie: 6/6 geslaagd.
- In de gewijzigde generieke bronbestanden is gecontroleerd dat de concrete
  lokale mapnamen en bekende specifieke incidentregelwaarden niet voorkomen.
- PHP-runtime ontbreekt in de voorbereidingsomgeving. PHP-syntaxis, de
  uitvoerbare PHP-testgroepen en de oude 0003d-regressies moeten nog worden
  uitgevoerd op de Windows-ontwikkelcomputer. Er is geen succesvolle PHP-
  uitvoering of praktijkresultaat geclaimd.
- Geen website gescand, geen echte genealogische gegevens gebruikt, geen
  GitHub-wijzigingen en geen eindgebruikersrelease gemaakt.

Na geslaagde lokale tests volgt bestand 3: Standalone Dashboard & Starter.
