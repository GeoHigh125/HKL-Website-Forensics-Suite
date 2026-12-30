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
- [x] Bestand 7: gezamenlijke regressies lokaal uitgevoerd: 470/476 geslaagd, 6 overgeslagen, 0 mislukt; 54/54 syntaxcontroles.
- [x] Bestand 7: Herd-compatibiliteit van de eindvalidatie en Git-opslagcontrole bevestigd.
- [ ] Bestand 7: bevestig de zes specifieke SKIP-redenen en controleer de staged wijzigingen.
- [x] Bestand 7: Git-status, commit en push bevestigd (9bb509b, 30 december 2026).
- [ ] Resterende meldingen bron voor bron beoordelen; actuele TNG-versie apart onderzoeken.

Praktijkmetingen: MediaWiki 46.044 records, 26 bevindingen; TNG 15.0.4
9.847 records, 158 bevindingen. De TNG-praktijkbron was een oudere
lokale kopie. TNG-padgegevens omvatten nog geen volledige bronhashes;
1.930 grote bestanden zijn steekproefsgewijs gecontroleerd. De resultaten
zijn geen schoonverklaring van een website.

## Commit 0003e — TNG Scanner Distribution (technisch gevalideerd, Git-cycle open)

- [x] Bestand 1: distributieprofiel en gecontroleerde broninventaris.
- [x] Bestand 2: standaardpolicy en isolatie van interne HKL-indicatoren.
- [x] Bestand 3: zelfstandige TNG-bediening, taalkeuze en lokale starter.
- [x] Bestand 4: clean builder, vaste bronlock, bestandshashes en manifest.
- [x] Bestand 4a/4b: binaire marker- en fragmentcontext gekalibreerd.
- [x] Bestand 4b.1: veilige synthetische regressiefixtures en distributiehygiëne.
- [x] Bestand 4c/4d: begrensde binaire verificatie en handmatige controleprioriteit naast de originele scores.
- [x] Bestand 4e/4e.1: dashboardintegratie, UTF-8-export en gerichte importdiagnostiek.
- [x] Praktijkimport 4e.1: 105/105 geselecteerde binaire bestanden, 0 onvolledig; juiste scan geaccepteerd, andere scan geweigerd.
- [x] Bestand 5: gezamenlijke validator, tweetalige handleidingen, Git-scopecontrole en testverslag voorbereid.
- [x] Bestand 5/5a: volledige gecombineerde Windows-eindvalidatie geslaagd: 89/89 syntax, 720/729 regressies, 9 verklaarde OS-afhankelijke skips, 0 mislukt.
- [x] Bestand 5a: Windows Git-padcompatibiliteit hersteld; finale Git-fixtures 11/11 (niet de werkelijke repositorycontrole).
- [x] Schone kandidaat 0.1.0-dev.4e.1: 40 vastgelegde bronnen, 46 exacte bestanden (44 payload), Windows-preflight geslaagd met PHP 8.4.27.
- [x] Definitieve technische testresultaten vastgelegd in de einddocumentatie.
- [ ] Bestand 5: Git-inhoud beoordelen, lokale commit bevestigen, push alleen naar bevestigde toegestane private repository.
- [ ] Openbare distributietoestemming, expliciete licentie en rechtencontrole.
- [ ] Verdere onafhankelijke praktijktests op een schone TNG-release en representatieve installaties, waaronder een actuele versie.

De privé-kandidaat blijft versie 0.1.0-dev.4e.1. In de praktijk bleven
158 oorspronkelijke bevindingen (0 kritiek, 75 hoog, 15 middel,
68 laag) met 85 prioriteits-, 10 context- en 63 reguliere controles.
Dit is geen clean-site-oordeel. De scanner blijft alleen-lezen voor
de scanbron en gebruikt aparte lokale rapportage.

### Vervolgvoorstellen (nog niet ingepland)

- Na licentie/toestemming en representatieve onafhankelijke tests: afzonderlijk
  besluit over openbare releaseverpakking en distributie aan TNG-gebruikers.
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
