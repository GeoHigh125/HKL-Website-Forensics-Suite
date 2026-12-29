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
- [ ] Git-status, commit en push bevestigen.

Een algemene veilige-domeinenlijst is niet toegevoegd. Een vertrouwde locatie of domeinnaam vormt geen bewijs van veilige code; individuele uitzondering en integriteitscontrole vereisen afzonderlijke onderbouwing.

## Eerstvolgende uitbreiding — TNG Scanner Foundation (voorstel)

- [ ] TNG-installatie herkennen op basis van lokale bestandsstructuur.
- [ ] TNG-specifieke directory- en bestandsclassificatie ontwerpen.
- [ ] Upload- en gegevenslocaties onderscheiden van programmamappen.
- [ ] Bestaande generieke PHP-detectie en geheugenbegrenzing hergebruiken.
- [ ] Testen op een lokale, geautoriseerde TNG-kopie en bekende schone versie.
- [ ] Resultaten en aantallen per platform afzonderlijk valideren.
- [ ] Pas na validatie een herbruikbare distributie voor andere TNG-beheerders overwegen.

De specifieke commitnummering van deze uitbreiding wordt bij de start vastgesteld; de onderstaande bestaande roadmap blijft behouden.

## Commit 0004
- Malware- en IOC-engine

## Commit 0005
- LocalSettings-audit
- HTML-, JSON- en CSV-rapportage
