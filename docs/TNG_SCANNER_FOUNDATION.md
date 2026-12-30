# TNG Scanner Foundation – technische documentatie

HKL Website Forensics Suite, Commit 0003d (30 december 2026).

## Doel

De TNG-module is een eerste herbruikbare scanner voor lokale kopieën van
The Next Generation of Genealogy Sitebuilding. Het ontwerp scheidt algemene
detectie van platformspecifieke context. Dat voorkomt dat TNG afhankelijk
is van een MediaWiki-padstructuur of van incidenten bij HKL. Er wordt geen
websitecode uitgevoerd en er worden geen bronbestanden gewijzigd.

## Architectuur

| Component | Functie |
|---|---|
| `app/Modules/TNG/TNGDetector.php` | Herkent vereiste structuursignalen en leest begrensde, letterlijke versie-informatie. |
| `TNGDirectoryClassifier.php` | Classificeert mappen als broncode, uploadopslag, gegevens, gemengd of onbekend; ondersteunt expliciete mapprofielen. |
| `TNGSpecificRiskDetector.php` | TNG-specifieke metadata-, opslaglocatie- en beperkte .htaccess-indicatoren. |
| `TNGContentProbe.php` | Begrensde herkenning van PHP-markers, bestandssignaturen en interpreterheaders onder andere extensies. |
| `TNGRiskScanner.php` | Combineert metadata, probe en PHP-analyse per record. |
| `app/Core/Detection/PhpAnalysisContext.php` | Geeft platform- en locatiecontext expliciet door aan de generieke PHP-analyse en worker. |
| `PhpPatternAnalyzer.php`, `PhpFileAnalyzer.php`, `PhpAnalysisWorker.php` | Contextgevoelige statische analyse, begrensd geheugengebruik en grote-bestandenroute. |
| `PhpBinaryMarker.php`, `PhpUploadEvidence.php` | Precisie van PHP-markers en uploadindicatoren. |
| `FindingConsolidator.php` | Consolidatie van onderliggende bevindingen zonder de scores simpelweg op te tellen. |
| `TNGScanInventory.php`, `TNGScanStorage.php` | Lokale padinventaris, begrensde JSON-opslag, checkpoints en procesvergrendeling. |
| `BatchTNGRiskScanner.php` | Sequentiële risicoanalyse, voortgang, rapporten en hervatcontrole. |
| `bin/tng-risk-scan.php` | CLI voor start, status en resume. |
| `TNGDashboardController.php`, `public/tng-api.php` | Lokale JSON-API voor inventaris, batches en rapporten. |
| `public/tng.php`, `public/assets/js/tng-dashboard.js` | Gebruikersinterface en TNG-runner. |
| `dashboard.css`, `dashboard-ui.js`, `resources/views/dashboard_*.php` | Gedeelde vormgeving en veilige rapportweergave voor TNG en MediaWiki. |

Bestandsnamen zonder map in de tabel staan in de eerder genoemde
module- of coremap. Zie [Precision Detection Engine](PRECISION_DETECTION.md)
voor het algemene scoremodel en de eerdere kalibratie.

## Verwerkingsketen

1. Platformherkenning op een stabiele lokale TNG-hoofdmap.
2. Keuze van mapprofiel en optionele historische incidentindicatoren.
3. Padinventaris met herkenning van niet leesbare of overgeslagen onderdelen.
4. Per batch: classificatie, metadata-indicatoren, begrensde probe voor
   andere extensies, en statische PHP-analyse waar daarvoor aanleiding is.
5. Consolidatie van de inhoudelijke en metadata-indicatoren per bestand.
6. Opslag van voortgang, risicotelling, dekking en onderliggende bevindingen.
7. Analyse en triage door de beheerder. Risicokleur is een prioriteit, geen
   bewijs van malware.

## Instellingen

- Standaard TNG: generiek profiel; bedoeld voor andere installaties.
- HKL: extra, lokale mapclassificatie. Een bekende map is niet automatisch
  veilig; de broncode blijft inhoudelijk analyseerbaar.
- Historische HKL-incidentindicatoren: afzonderlijk opt-in. Algemene
  detectoren blijven ook zonder deze specifieke indicatoren actief.
- De geselecteerde instellingen zijn vastgelegd voor die scan en kunnen
  niet stilzwijgend tijdens hervatten worden gewijzigd.
- Open een lokale reservekopie, nooit een gedeelde online map die verandert.

Versiedetectie gebruikt geen wachtwoorden, TNG-configuratie of uitvoer
van de onderzochte installatie. Er wordt geen actuele kwetsbaarheid of
patchstatus afgeleid uit alleen het versienummer.

## Dekking en precisie

De padinventaris bevat geen volledige SHA-256 per TNG-bronbestand.
Bij grotere niet-PHP-bestanden leest de begrensde probe maximaal het begin
en einde (32 KiB per deel); bestanden tot en met 64 KiB kunnen volledig
worden geprobed. Niet-aaneengesloten samples worden niet samengevoegd
tot kunstmatige markers. De probe is geen volledige binaire malwareanalyse.
Er wordt niet gedecomprimeerd of TNG-code uitgevoerd.

PHP-kandidaten krijgen de begrensde Precision Detection Engine. Grote
bronnen kunnen in een afzonderlijke worker worden verwerkt; onvolledigheid
wordt vastgelegd als de limieten of beschikbaarheid dat vereisen.
Een extensie, PHP-marker of tekstuele IOC is op zichzelf niet voldoende
voor een definitieve malwareconclusie. Beoordeel combinaties van context,
codepatronen, bronintegriteit en serverlogboeken.

## Lokale rapportbestanden

Binnen `storage/scans/<scan-id>/`:

| Bestand | Inhoud |
|---|---|
| `manifest.json` | Vastgelegde scaninstellingen en broncontext. |
| `inventory.jsonl` | Padinventaris. |
| `progress.json` | Inventarisvoortgang. |
| `risk-progress.json` | Risicovoortgang en checkpoint. |
| `findings.jsonl` | Bevindingen en onderliggende indicatoren. |
| `risk-summary.json` | Samenvatting van tellingen en dekking. |

Andere interne opslagbestanden kunnen aanwezig zijn, bijvoorbeeld een
vergrendelbestand. Wijzig of verwijder die niet tijdens een scan.
Bewaar alle rapporten privé, buiten Git. Deel desnoods alleen geschoonde
tellingen en indicatoren zonder bronpaden of persoonsgegevens.

## Gebruik en hervatten

Start en open rapporten via het lokale dashboard; de CLI biedt dezelfde
TNG-batchscan. Inventarisatie is één aanvraag. De risicoanalyse loopt in
bevestigde batches. Bij onderbreking kan een reeds geïnventariseerde scan
worden hervat met hetzelfde ID en dezelfde bron. De lopende batch moet
eerst worden voltooid voordat pauzeren is bevestigd. Bij een onderbroken
inventarisatie zonder voltooid manifest is een nieuwe scan nodig.

De TNG-API heeft lokale requestcontroles (loopback, host en JSON POST);
dat is geen algemene authenticatie. Gebruik alleen de PHP-developmentserver
op 127.0.0.1. Zie [installatie](TNG_DASHBOARD_INSTALLATIE.md).

## Distributie aan andere TNG-gebruikers

Eerst testen op representatieve TNG-versies, mapstructuren en uitbreidingen,
de gebruikersdocumentatie afronden en een afzonderlijk distributiepakket
maken zonder websitebestanden, rapporten, lokale paden en privéprofielen.
De standaardfunctionaliteit is niet afhankelijk van HKL-incidentindicatoren.
Een integriteitsbaseline, databasedetectie, automatische opschoning en
productiehosting zijn geen gerealiseerde functies in deze commit.
