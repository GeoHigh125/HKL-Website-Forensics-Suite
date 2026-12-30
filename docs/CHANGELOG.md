# Changelog

## 0.1.0 — Commit 0001
- Eerste projectstructuur.
- PSR-4 Composer-autoloading.
- Applicatiekern en MediaWiki-module toegevoegd.
- Alleen-lezen basisdashboard toegevoegd.

# Changelog

## 0.2.0 — Commit 0002

### Nieuw

- MediaWiki Detector toegevoegd.
- Directory Classifier toegevoegd.
- ScanService toegevoegd.
- Dashboard uitgebreid met scanfunctionaliteit.
- Offline scanmodus geïntroduceerd.
- Scan-ID toegevoegd.
- Statistieken per categorie toegevoegd.
- Overzicht van onbekende mappen toegevoegd.

### Verbeterd

- Directory Classifier uitgebreid met:
  - Installer (`mw-config`)
  - Database (`sql`)
- MediaWiki-directoryherkenning verhoogd naar **100%**.

### Resultaat

- 4136 mappen geclassificeerd.
- 4136 bekende mappen.
- 0 onbekende mappen.

## Commit 0003 – File Inventory Engine

### Nieuw

- FileClassifier toegevoegd.
- MetadataEngine toegevoegd.
- HashEngine toegevoegd.
- FileInventory toegevoegd.
- Dashboard uitgebreid met bestandsinventarisatie.
- Eerste integratie tussen directory-, file-, metadata- en hashanalyse.

### Praktijktest

Tijdens de eerste scan van een volledige MediaWiki-installatie bleek dat een complete inventarisatie van alle bestanden niet binnen de standaard PHP-requestlimiet van 30 seconden past.

### Ontwerpbeslissing

De inventarisatie wordt vanaf Commit 0003a vervangen door een asynchrone batch-engine.

### Resultaat

- Fundament voor bestandsanalyse gereed.
- Batcharchitectuur voorbereid.
- SHA-256 gekozen als standaard integriteitshash.

## Commit 0003a – Asynchronous Scan Engine

### Nieuw

- BatchFileInventory geïntroduceerd.
- Asynchrone scanarchitectuur geïmplementeerd.
- ScanController toegevoegd.
- BatchController toegevoegd.
- ProgressController toegevoegd.
- ApiRouter toegevoegd.
- JSON API (`public/api.php`) toegevoegd.
- JavaScript Scan Engine ontwikkeld.
- Dashboard uitgebreid met live voortgang.

### Verbeteringen

- Time-out van grote scans opgelost door batchverwerking.
- SHA-256 als standaard integriteitshash voor inventarisaties.
- Scanresultaten worden tussentijds opgeslagen.
- Voortgang wordt realtime bijgewerkt.

### Resultaat

- Grote websites kunnen zonder PHP time-out worden verwerkt.
- Eerste succesvolle scan uitgevoerd op een MediaWiki-installatie.
- Getest op ruim **46.000 bestanden**.

## 0.3.1 — Commit 0003b

### Nieuw

- MediaWikiRiskScanner toegevoegd.
- BatchMediaWikiRiskScanner toegevoegd.
- RiskController toegevoegd.
- Nieuwe risico-endpoints toegevoegd aan de API-router.
- JavaScript Risk Engine toegevoegd.
- Risicoanalyse gekoppeld aan de bestaande inventarisatiescan.
- Live risicotellingen toegevoegd voor:
  - kritiek;
  - hoog;
  - middel;
  - laag.
- Bevindingenoverzicht toegevoegd met bestand, categorie, reden en indicatoren.

### Technische werking

Na voltooiing van de bestandsinventarisatie start automatisch een tweede batchfase:

1. inventarisrecords lezen;
2. uitvoerbare bestanden in risicolocaties herkennen;
3. verdachte bestandsnamen controleren;
4. PHP-codepatronen beoordelen;
5. bevindingen opslaan in `findings.jsonl`;
6. samenvatting opslaan in `risk-summary.json`.

### Praktijktest

De eerste volledige MediaWiki-risicoscan is succesvol uitgevoerd op:

- 46.044 bestanden;
- 68 initiële bevindingen;
- 6 critical;
- 4 high;
- 0 medium;
- 58 low.

### Evaluatie

De volledige technische keten werkt:

- asynchrone inventarisatie;
- automatische risicoanalyse;
- batchverwerking;
- live voortgang;
- opslag en weergave van bevindingen.

De praktijktest toont daarnaast dat de detectieregels nog contextgevoeliger moeten worden. Officiële MediaWiki-core-, extension-, maintenance- en vendorbestanden veroorzaken momenteel nog false positives.

## Commit 0003c.1 — Precision Detection Engine (29 december 2026)

### Nieuw en verbeterd

- Gekalibreerde PHP-risicodetectie met `DetectionScore`, `SafeContext` en `PhpPatternAnalyzer`.
- Tokenherkenning van commentaar, letterlijke strings, interpolatie en daadwerkelijke PHP-code.
- Geheugenbegrenzing en aparte lokale analyseworker voor grotere PHP-bronnen; expliciete melding bij een onvolledige analyse.
- Gedeelde MediaWiki-locatieclassificatie: bekende programmamappen krijgen niet alleen wegens hun naam een opslagrisico.
- Eén samengevoegde bevinding per normaal inventarisrecord, met de oorspronkelijke controles als evidence. Scores worden niet bij elkaar opgeteld.
- Consistente scores voor bestandskenmerken, zichtbare onvolledigheid en correcte telling van opgeslagen analysefouten.
- Onderscheid tussen globale functies, objectmethoden, statische methoden, declaraties, constructors en attribuutnamen. De bestaande inhoudelijke scoretoekenningen en tekstuele IOC-patronen blijven behouden.
- 176 regressietests, inclusief geheugenbegrenzing en batch-/workerscenario's.

### Praktijktest

Op de lokale MediaWiki-kopie zijn beide scanfasen voltooid voor 46.044 inventarisrecords. De referentiemeting binnen deze ontwikkelfase (182 bevindingen) is teruggebracht tot 26 meldingen: 1 kritiek, 1 hoog, 3 middel en 21 laag. De inventarisatie duurde bij de laatste meting 2 minuten; een afzonderlijke tijd voor de risicoanalyse is niet gemeten.

De laatste JSONL-uitvoer en samenvatting bevestigen 26 unieke paden, nul mislukte records en geen gerapporteerde onvolledige analyses. De beheerder rapporteerde 176/176 geslaagde regressietests. Zie [testverslag Commit 0003c.1](TESTVERSLAG_COMMIT_0003c.1.md) en [technische documentatie](PRECISION_DETECTION.md).

### Afbakening

Het aantal meldingen is met 85,7% afgenomen ten opzichte van de referentiemeting van deze fase. Dit is geen gemeten detectiegraad of bewijs van een schone website. Alle resterende rapportregels zijn voorlopig getrieerd; de bronintegriteit blijft open. De nieuwe codefase is lokaal functioneel gevalideerd; de Git-publicatie wordt door de beheerder uitgevoerd.



## Commit 0003d — TNG Scanner Foundation (30 december 2026)

### Nieuwe TNG-module

- TNG Detector en veilige statische versiedetectie zonder configuratiebestanden uit te voeren.
- Directoryclassificatie met standaard- en optioneel HKL-mapprofiel; historische HKL-incidentindicatoren zijn een afzonderlijke keuze.
- TNG-specifieke metadata-, opslaglocatie- en bestandsindicatoren.
- Integratie van de generieke Precision Detection Engine met expliciete platformcontext, inclusief worker, geheugenbegrenzing en begrensde probes van niet-PHP-bestanden.
- Kalibratie van bron- en opslagcontext, uploadindicatoren en PHP-markers onder andere extensies.
- Batchscanner, lokale padinventaris, checkpoints, CLI, rapportopslag en dekkingsstatistieken.
- TNG-dashboard met start, pauze/hervat, openen van opgeslagen rapporten, ernstfilter en serverpaginering.

### Gedeelde onderdelen en prestatieverbetering

- Hergebruik van Fileinfo binnen MediaWiki, adaptieve inventarisbatches en gereduceerde browserwachttijd. De volledige SHA-256 per succesvol verwerkt inventarisrecord blijft behouden.
- Read-only prestatie-CLI voor analyse en vergelijking van opgeslagen rapporten, inclusief integriteits- en tellingchecks.
- Gemeenschappelijke navigatie, stylesheet, voortgang, risicokaarten, rapportpresentatie en ernstfilters voor MediaWiki en TNG.
- MediaWiki toont 25 bevindingen per pagina uit het bestaande volledige API-antwoord. TNG behoudt serverpaginering. Mislukte rapportaanvragen worden niet als lege succesvolle rapporten gepresenteerd.

### Praktijktests en prestaties

- MediaWiki: 46.044 records, 26 bevindingen (1 kritiek, 1 hoog, 3 middel, 21 laag). Inventarischeckpointduur 415 naar 50 seconden; risicoanalyse 38 seconden in beide gemeten runs. Alle 11 toepasselijke vergelijkingschecks geslaagd, inclusief identieke records, SHA-256 en bevindingen.
- TNG 15.0.4: 9.847 records, 158 bevindingen (0 kritiek, 5 hoog, 15 middel, 138 laag), 1.199 afgeronde PHP-kandidaten, 0 onvolledige PHP-analyses, 1.930 steekproeven, beperkte analysedekking. Bij hetzelfde HKL-mapprofiel en incidentindicatoren uit: 12 naar 7 seconden inventarischeckpointduur, 148 naar 18 seconden risicocheckpointduur. Alle 9 toepasselijke vergelijkingschecks geslaagd; 2 hashchecks niet van toepassing.
- Beide vernieuwde dashboards lokaal functioneel getest door de beheerder; 32/32 JavaScript-regressietests geslaagd.

Deze metingen zijn niet gelijk aan een zuivere CPU-benchmark, en gelijkblijvende bevindingen bewijzen geen malwarevrijheid. De TNG-praktijkbron was een oude lokale kopie, niet de actuele live installatie.

### Eindvalidatie

- Centrale, lokale regressiecontrole met 13 PHP-suites, 3 JavaScript-suites en syntaxcontroles (zonder scanpad).
- Technische TNG-documentatie, testverslag en gecontroleerde Git-cycle.
- Windows/Herd-compatibiliteit van de centrale runner via de optionele omgevingsvariabele `HKL_PHP_BINARY`, zonder een shell of aanpassing aan PHP/Herd.
- Eindregressie bevestigd door de beheerder op Windows (PHP 8.4.27, Node.js 26.4.0): 54/54 syntaxcontroles, 470/476 regressietests geslaagd, 6 overgeslagen en 0 mislukt. Alle 14 testgroepen voldeden aan de runnercriteria.
- Git-opslagcontrole bevestigd: het voorbeeldscanpad wordt genegeerd; onder de gecontroleerde opslagmappen worden uitsluitend vier .gitkeep-bestanden gevolgd. De specifieke SKIP-redenen en de staged wijzigingen worden vóór commit/push beoordeeld.
- Geen nieuwe detectieregels, scorewijzigingen of releaseversienummer in bestand 7. Zie [testverslag](TESTVERSLAG_COMMIT_0003d.md) en [eindvalidatie](FINAL_VALIDATION_0003d.md).

## Commit 0003e — TNG Scanner Distribution

Privé-kandidaat: **0.1.0-dev.4e.1**. Openbare vrijgave geblokkeerd.
De gecombineerde Windows-eindvalidatie en schone kandidaat zijn
technisch gevalideerd. De lokale Git-cycle staat nog open.

### Nieuw

- Standaard TNG-policy in browser, CLI, werkers, checkpoints en aanvullende diagnose; intern HKL-profiel blijft in de suite.
- Zelfstandig lokaal dashboard met Nederlands/English, Windows-starter en preflight.
- Schone candidate builder vanuit 40 vastgelegde bronbestanden, 21 lokale PHP-classes, 46 bestanden inclusief manifest en SHA-256-controle.
- Begrensde binaire structuur- en markercontext; geen algemene uitzondering voor afbeeldingen of PDF.
- Optionele binaire verificatie en handmatige reviewprioriteit naast oorspronkelijke bevindingen.
- Gedeelde importcomponent met scan-ID, originele recordprojectie en rapport-/inventarishash.
- Rechtstreekse UTF-8-export zonder PowerShell-tekstpipeline, gerichte foutmeldingen en limieten.
- Gezamenlijke eindvalidatie met actuele testgroepen en echte schone HTTP-testkandidaat, read-only Git-scopecontrole en NL/EN handleidingen.

### Validatie en grenzen

- Windows-eindvalidatie na Bestand 5a: 89/89 syntaxcontroles, 720/729 regressies geslaagd, 9 OS-afhankelijke skips, 0 mislukt. Vier eerdere Git-fixturefouten opgelost; finale Git-fixtures 11/11.
- Schone kandidaat bevestigd: 40 vastgelegde bronnen, 46 exacte bestanden (44 payload), PHP 8.4.27 en geslaagde Standard TNG-preflight zonder serverstart.
- Praktijk 4e.1: 105/105 geselecteerde binaire bestanden, geen onvolledige verificaties; 158 oorspronkelijke bevindingen behouden. Controleprioriteit: 85 prioriteit, 10 context, 63 regulier.
- Een ander scan-ID werd correct geweigerd; het juiste rapport daarna ingelezen. Geen automatische verwijdering, verlaging of malwarevrijverklaring.
- Er zijn geen externe Composer-pakketten toegevoegd. Node.js is optioneel voor de zelfstandige basisscanner, nodig voor diagnostiek en ontwikkeling.
- Licentie blijft onbevestigd; geen publieke distributie, publicatierecht of release-tag verleend.
