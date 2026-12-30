# Roadmap

## Commit 0001 — gereed
- Projectstructuur
- Composer-autoloading
- Modulecontract
- Applicatiekern
- Eerste MediaWiki-module
- JSON-rapportwriter
- Basisdashboard

## Commit 0002 — Gereed ✅

- [x] Scanpad
- [x] MediaWiki Detector
- [x] Directory Classifier
- [x] ScanService
- [x] Dashboard
- [x] Offline Scan
- [x] Directory-statistieken
- [x] 100% directoryclassificatie

## Commit 0003 ✅

- [x] FileClassifier
- [x] MetadataEngine
- [x] HashEngine
- [x] FileInventory
- [x] Dashboardintegratie

## Commit 0003a ✅

### Asynchronous Scan Engine

- [x] Batch File Inventory
- [x] ScanController
- [x] BatchController
- [x] ProgressController
- [x] ApiRouter
- [x] JSON API
- [x] JavaScript Scan Engine
- [x] Dashboard Progress

## Commit 0003b — Gereed ✅

### MediaWiki IOC Detection Engine

- [x] MediaWikiRiskScanner
- [x] BatchMediaWikiRiskScanner
- [x] RiskController
- [x] Risk API-endpoints
- [x] JavaScript Risk Engine
- [x] Automatische start na inventarisatie
- [x] Live risicotellingen
- [x] Bevindingenoverzicht
- [x] Eerste volledige praktijktest

## Commit 0003c / 0003c.1 — Lokaal functioneel gevalideerd

### Precision Detection Engine

- [x] Contextgevoelige PHP-detectie, scoremodel en tekstuele IOC-herkenning.
- [x] Tokenizer: commentaar, strings en echte PHP-code.
- [x] Geheugenbegrenzing, afzonderlijke analyseworker en expliciete onvolledigheid.
- [x] Gedeelde MediaWiki-locatieclassificatie voor broncode en opslag.
- [x] Samenvoegen van controles en consistente risicotelling.
- [x] Function & Method Call Precision.
- [x] 176/176 regressietests gerapporteerd door beheerder.
- [x] Praktijktest: 46.044 records, 26 bevindingen.
- [x] Technische documentatie en testverslag.
- [x] Resterende rapportregels getrieerd aan de hand van de nieuwste findings en risk-summary.
- [x] Telling: 26 unieke paden, 0 mislukte records, geen onvolledigheid gerapporteerd.
- [ ] Bronintegriteit en individuele afwijkingen verifiëren met betrouwbare referentiebestanden.
- [x] Git-status, commit en push bevestigd op 29 december 2026 (3c9bdce).

Een algemene veilige-domeinenlijst is niet toegevoegd. Een vertrouwde locatie of domeinnaam vormt geen bewijs van veilige code; individuele uitzondering en integriteitscontrole vereisen afzonderlijke onderbouwing.

## Commit 0003d — TNG Scanner Foundation (lokaal functioneel gevalideerd)

- [x] Bestand 1: TNG-platform- en versieherkenning.
- [x] Bestand 2: TNG-mapclassificatie met optioneel HKL-profiel.
- [x] Bestand 3: TNG-specifieke risicodetectie.
- [x] Bestand 4: integratie van de generieke Precision Detection Engine.
- [x] Bestand 4a: TNG-precisiekalibratie.
- [x] Bestand 5: batchscanner, padinventaris, checkpoints en CLI.
- [x] Bestand 6: platformselectie en TNG-dashboard.
- [x] Bestand 6a: prestatievalidatie en optimalisatie.
- [x] Bestand 6b: gedeelde dashboards en CSS; 32/32 JavaScript-tests en praktijkcontrole.
- [x] Bestand 7: documentatie en centrale eindvalidatie voorbereid.
- [ ] Bestand 7: gezamenlijke regressies lokaal uitvoeren en SKIP-redenen beoordelen.
- [ ] Bestand 7: Git-status, commit en push bevestigen.
- [ ] Resterende meldingen bron voor bron beoordelen; actuele TNG-versie apart onderzoeken.

Praktijkmetingen: MediaWiki 46.044 records, 26 bevindingen; TNG 15.0.4
9.847 records, 158 bevindingen. De TNG-praktijkbron was een oudere
lokale kopie. TNG-padgegevens omvatten nog geen volledige bronhashes;
1.930 grote bestanden zijn steekproefsgewijs gecontroleerd. De resultaten
zijn geen schoonverklaring van een website.

### Vervolgvoorstellen (nog niet ingepland)

- Releaseverpakking, gebruikershandleiding en tests op representatieve TNG-versies
  en installaties; pas daarna distributie aan andere TNG-gebruikers.
- Optionele TNG-integriteitsbaseline en vergelijking met een geautoriseerde
  schone kopie van dezelfde versie en extensies.
- Gedeelde rapportage, verbeterde dekking en overzicht van bestaande scans.
- Verdere platformmodules voor Piwigo, WordPress en Laravel.
- Geen automatische verwijdering op basis van een score of bestandsnaam.

De onderstaande eerder afgesproken roadmap blijft behouden; aanvullingen
zijn voorstellen, geen reeds gerealiseerde functionaliteit.

## Commit 0004
- Malware- en IOC-engine

## Commit 0005
- LocalSettings-audit
- HTML-, JSON- en CSV-rapportage
