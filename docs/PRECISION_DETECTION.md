# Precision Detection Engine — technische documentatie

**HKL Website Forensics Suite — Commit 0003c.1**
**Stand:** 29 december 2026

Zie ook [testverslag](TESTVERSLAG_COMMIT_0003c.1.md),
[architectuur](ARCHITECTUUR.md), [changelog](CHANGELOG.md) en
[roadmap](ROADMAP.md).

## Uitgangspunten

- Voer de scanner lokaal uit op een geautoriseerde kopie van de website.
- Lees de te onderzoeken bestanden als data; de scanner voert de broncode
  van een onderzocht PHP-bestand niet uit. De eigen analyseworker wordt
  wel als afzonderlijk PHP-proces gestart.
- Er vindt geen automatische quarantaine, wijziging of verwijdering van
  bronbestanden plaats.
- Een melding is een heuristische controleprioriteit. Een score en het
  indicatieve zekerheidspercentage zijn geen kansberekening van besmetting.
- Bewaar scanresultaten privé; paden, hashes, bestandsnamen en
  foutinformatie kunnen gevoelige informatie over een installatie bevatten.
- Bind de ontwikkelserver uitsluitend aan localhost. Publiceer deze
  ontwikkeltool niet op een publiek toegankelijke webserver.

## Rollen van de ontwikkelde componenten

| Relatief pad | Functie |
|---|---|
| app/Core/Detection/DetectionScore.php | Risicopunten, ernst, heuristische zekerheid en scoreverantwoording |
| app/Core/Detection/SafeContext.php | Context- en locatieclassificatie, bescherming tegen onterechte contextverlaging |
| app/Core/Detection/PhpSourceTokenizer.php | Statische tokenprojectie met behoud van posities, onderscheid tussen commentaar, strings, echte code, functie- en methodecontext |
| app/Core/Detection/PhpPatternAnalyzer.php | PHP-patrooncontrole, combinatieregels, tekstuele IOC-signalen en contextscore |
| app/Core/Detection/PhpAnalysisLimits.php | Geheugen- en groottebudgetten, begrensde bronlezing |
| app/Core/Detection/PhpFileAnalyzer.php | Directe of afzonderlijke analyse; expliciete onvolledige uitkomst |
| app/Core/Detection/PhpAnalysisWorker.php | Eigen lokale CLI-worker voor grotere bestanden |
| app/Core/Detection/FindingConsolidator.php | Eén hoofdbevinding per normaal inventarisrecord, met onderliggende evidence |
| app/Modules/MediaWiki/MediaWikiRiskScanner.php | MediaWiki-bestands- en inhoudscontroles |
| app/Modules/MediaWiki/BatchMediaWikiRiskScanner.php | Risicoanalyse per batch, opslag en risicotellingen |
| public/assets/js/scan-dashboard.js | Veilige tekstweergave, score, onzekerheid, evidence en voortgang |

## Scanverloop

1. Inventarisatie maakt een manifest en inventarisrecords met bestandspad,
   classificatie en metadata (inclusief SHA-256 waar beschikbaar).
2. De risicoanalyse leest de opgeslagen records in batches en voert
   locatie-, extensie- en bestandsnaamcontroles uit.
3. Voor PHP-bestanden wordt, binnen de bestaande grenzen, statische
   inhoudsanalyse uitgevoerd. Context en bekende IOC's worden beoordeeld.
4. De consolidator bewaart de controles per inventarisrecord als evidence
   en bepaalt een hoofdbevinding.
5. De batchscanner slaat de bevindingen en voortgang lokaal op in JSONL/JSON.
6. Het dashboard toont ernst, score, indicatieve zekerheid, bestand,
   categorie, reden, indicatoren en contextverlaging.

### Tokenisatie en functieprecisie

De oorspronkelijke bron, commentaarvrije weergave en tokenprojectie
houden dezelfde byteposities. De projectie maskeert gewone stringtekst,
commentaar en namen in ondubbelzinnige niet-globale functiecontexten.
Dit voorkomt bijvoorbeeld dat een database-objectmethode met de naam
exec automatisch als een systeemfunctie wordt gerapporteerd. De echte
argumenten en methodenbody blijven onderzocht.

Globale functieaanroepen, ook met expliciete globale namespace-separator,
worden herkend. Definitief gekwalificeerde eigen namen worden niet als
globale ingebouwde functies behandeld. Onopgeloste relatieve of
ongekwalificeerde namen blijven conservatief behandeld. Er is geen
volledige alias-, type- of dynamische gegevensstroomresolver; een
benoemde methode kan alsnog een risicovolle wrapper zijn.

### Locatieprecisie

Bekende MediaWiki-broncodepaden, zoals includes/Upload en includes/cache,
zijn geen echte upload- of cacheopslag enkel op grond van hun naam. Voor
deze bekende contexten vervalt de onterechte locatie-indicator. Andere
echte opslag- en tijdelijke mappen behouden hun locatie-indicator,
ook wanneer zij verder genest zijn.

De locatie-uitzondering sluit geen PHP-inhoud uit van controle. De regels
zijn specifiek voor de MediaWiki-mapstructuur. Toepassing op TNG, Piwigo
of Laravel vereist een eigen locatieprofiel.

### Geheugenbeheer

De huidige beleidwaarden uit PhpAnalysisLimits:

| Limiet | Waarde |
|---|---:|
| Bovengrens directe PHP-bronroute | 192 KiB (daarnaast geheugenschatting) |
| Maximale volledige bronanalyse | 8 MiB |
| Maximale begrensde tekstuele fallback | 16 MiB |
| Leeschunk | 64 KiB |
| Geheugenlimiet afzonderlijke worker | 512 MiB |
| Maximale wandkloktijd worker | 12 seconden |

De limieten zijn geen garantie tegen alle resource-uitputting; op
grote of afwijkende bestanden kan de volledige inhoudsanalyse stoppen.
Een ontbrekende match, een analysefout en een onvolledige analyse zijn
verschillende situaties. Wanneer de worker niet beschikbaar is of de
bron niet volledig kan worden verwerkt, rapporteert de scanner
onvolledigheid en eventueel gevonden tekstuele IOC's. De scan kan
daarna doorgaan met volgende records.

### Score en consolidatie

De bestaande inhoudelijke scores worden niet willekeurig herijkt.
Bestandskenmerken krijgen een score volgens de bestaande schaal:
laag 25, middel 60, hoog 100, kritiek 130 (waar een dergelijk
ernstniveau van toepassing is). Bij samenvoeging bepaalt eerst de
hoogste ernst en vervolgens de hoogste score de hoofdbevinding. Er
wordt niet gesommeerd, omdat hetzelfde signaal bijvoorbeeld al aan de
PHP-score kan hebben bijgedragen.

Onderliggende evidence blijft beschikbaar met de afzonderlijke
indicatoren, scores en scoreverantwoording. Bij onvolledigheid wordt
geen kunstmatige inhoudelijke nulscore toegekend; een onafhankelijke
metadata-score kan wel zichtbaar blijven, met vermelding van de
analyseonvolledigheid. Het dashboard gebruikt een streepje wanneer
score of zekerheid niet is berekend.

De samenvoeging is per inventarisrecord. Er is nog geen generieke
deduplicatie van beschadigde inventarissen met dubbel opgenomen
bestanden, noch een migratie van oude rapporten.

## Lokale installatie en zelftest

Open PowerShell in de projecthoofdmap. Zorg dat Composer reeds de
autoloading heeft gegenereerd.

```powershell
composer install
php -v
php -d memory_limit=128M tests/DetectionTokenizerRegression.php
php -d memory_limit=128M tests/DetectionMemoryRegression.php
php -d memory_limit=128M tests/DetectionLocationRegression.php
php -d memory_limit=128M tests/DetectionFindingRegression.php
php -d memory_limit=128M tests/DetectionCallRegression.php
```

De versie van deze testset bevat respectievelijk 33, 18, 50, 21 en 54
gevallen (176 totaal). Run iedere suite in haar eigen PHP-proces.
Een mislukte suite, afwijkend totaal of PHP-fout vraagt om onderzoek
voordat de wijzigingen worden gepubliceerd.

Start daarna desgewenst:

```powershell
php -d memory_limit=128M -S 127.0.0.1:8080 -t public
```

Open http://127.0.0.1:8080, kies de lokale installatiekopie en wacht
tot inventarisatie en risicoanalyse afzonderlijk voltooid zijn.

### Rapporten terugvinden

De bijbehorende scanmap is `storage/scans/<scan-id>/`. Controleer
`progress.json` voor de inventarisatie, `risk-progress.json` voor de
risicoanalyse, `risk-summary.json` voor totalen en `findings.jsonl`
voor de individuele bevindingen. Het bestand `inventory.jsonl` kan
groot zijn en bevat o.a. lokale paden en andere installatiegegevens.

Deze bestanden horen **niet in Git**. Controleer vóór het publiceren
niet alleen .gitignore maar ook of eerder gevolgde runtimebestanden
nog in de Git-index staan. Gebruik geen brede `git add .` zonder
voorafgaande controle van de te publiceren bestanden.

## Bekende beperkingen en vervolg

- Statische heuristieken kunnen foutpositieve en foutnegatieve resultaten
  geven; zelfs alle regressietests samen vormen geen bewijs van een
  malwarevrije installatie.
- Volledig bewijs van integriteit vereist een betrouwbare referentie van
  dezelfde versies en controle van lokale aanpassingen.
- De scanner analyseert in deze fase geen volledige database, webserverlog,
  hostingaccount of runtimegedrag.
- Bestands- en broncodeclassificatie is platformafhankelijk.
- Afzonderlijke duur van de risicoanalyse zichtbaar maken is een toekomstig
  dashboardverbeterpunt.
- Ontwikkel de TNG-module als afzonderlijk locatie- en platformprofiel met
  hergebruik van de generieke detectiekern en opnieuw gevalideerde regels.
