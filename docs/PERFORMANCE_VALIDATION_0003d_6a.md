# Commit 0003d – Bestand 6a: Performance Validation & Optimization

## Aanleiding

MediaWiki-inventarisatie (lokale kopie van HKL, 46.044 bestanden):
eerder circa 2:00 in het browserdashboard en bij de nieuwe test 6:56.
De risicotelling bleef 1 kritiek, 1 hoog, 3 middel, 21 laag (26 totaal).
De oorzaak van het verschil is nog niet gemeten. Cache, schijfsnelheid,
belasting en browserwachttijd kunnen verschil maken. Deze stap belooft
geen bepaalde versnelling of schoonverklaring.

## Wijzigingen

- MetadataEngine hergebruikt waar beschikbaar één Fileinfo-object per
  engine-instance; dezelfde content-based MIME-vraag per bestand. Geen
  MIME-resultaatcache, geen uitsluiting en fallback naar de oorspronkelijke
  mime_content_type-route. De optie reuseMimeDetector=false is alleen nuttig
  als regressiereferentie.
- BatchFileInventory houdt timings bij per fase en stopt een batch zo
  mogelijk rond vier seconden, **tussen** complete records. Een enkel groot
  bestand mag langer duren. Iedere SHA-256 wordt volledig berekend.
- De MediaWiki-browserengine gebruikt standaard 25 ms wachttijd en past
  de aangevraagde batchgrootte beheerst aan van 25 tot 250 bestanden bij de
  bestaande startgrootte van 100. Aanvragen blijven sequentieel; de server
  bepaalt de werkelijk verwerkte records. De bestaande absolute bovengrens
  van 500 bestanden blijft intact bij expliciete configuratie.
- Het MediaWiki-dashboard toont een uitklapbare prestatiemeting. De
  prestatiecomponent wordt bij een lopende scan maximaal één keer per
  seconde bijgewerkt, plus de eindmeting. Ook wordt de rode foutstatus
  van een vorige scan gewist bij nieuwe geldige voortgang.
- Een read-only CLI toont bestaande MediaWiki- en TNG-scantijden en
  vergelijkt afgeronde rapporten record voor record via geordende multiset-
  fingerprints. Het vergelijkt alle velden van bevindingen en inventaris,
  bestandspaden en (MediaWiki) volledige SHA-256-dekking. Het controleert
  duplicaten en tellingen. Geen bronbestanden worden opnieuw geopend.
- Geen wijziging in PHP-detectieregels, scores, TNG-batchscanner,
  TNG-dashboard, manifeststructuur, inventarisrecordstructuur of
  MediaWiki-risicoscanner. Nieuwe timingvelden in progress.json zijn
  aanvullend; oude checkpoints zonder deze velden blijven leesbaar.

## Installatie

1. Stop de lokale PHP-server met Ctrl+C in de VS Code-terminal.
2. Controleer of je zelf deze vier bestaande bestanden hebt gewijzigd:

```powershell
git diff HEAD -- app/Core/Metadata/MetadataEngine.php app/Core/Inventory/BatchFileInventory.php public/assets/js/scan-engine.js public/assets/js/scan-dashboard.js
```

De pakketversies zijn gebaseerd op commit 3c9bdce en de eerdere
0003d-pakketten; behoud eventuele eigen wijzigingen. Pak de ZIP direct uit
in D:\Development\HKL-Website-Forensics-Suite, niet in een extra submap.

3. PHP-syntax en regressie (PHP 8.1+):

```powershell
php -l app/Core/Metadata/MetadataEngine.php
php -l app/Core/Inventory/BatchFileInventory.php
php -l app/Core/Performance/ScanPerformanceReport.php
php -l bin/scan-performance.php
php -l tests/ScanPerformanceRegression.php
php -d memory_limit=128M tests/ScanPerformanceRegression.php
php -d memory_limit=128M tests/TNGBatchRiskRegression.php
```

Verwacht 16/16 nieuwe PHP-tests en de bekende platformafhankelijke SKIP
bij de TNG-batchtests op Windows. In de bouwomgeving was PHP niet
beschikbaar; de PHP-tests zijn hier voorbereid en lexicaal gecontroleerd,
niet werkelijk uitgevoerd.

Optioneel als Node.js aanwezig is:

```powershell
node --test tests/ScanPerformanceBrowserRegression.js
node --test tests/TNGDashboardBrowserRegression.js
```

11 nieuwe JavaScript-tests en 12 eerdere TNG-dashboardtests zijn
gesimuleerde API/DOM-tests. Geen live PHP-browserbenchmark.

## Praktijktest 1 – baseline vastleggen

```powershell
php -d memory_limit=128M bin/scan-performance.php list
```

Noteer het nieuwste afgeronde MediaWiki-scan-ID (de test van ongeveer 6:56).
Bewaar de oude rapporten in storage/scans. Ze hoeven niet in Git.
Een oudere snellere scan uit 0003c.1 kan als extra referentie dienen als de
bron niet is veranderd. De CLI leest alleen lokale rapportage; het
schrijft geen bestanden.

## Praktijktest 2 – nieuwe MediaWiki-scan

```powershell
php -d memory_limit=128M -S 127.0.0.1:8080 -t public
```

Open http://127.0.0.1:8080/ en Ctrl+F5. Scan dezelfde lokale kopie:
E:\back_HKL_Public_2026-07-07\historischekringlosser.nl\public_html\wiki1

Open na voltooiing 'Prestatiemeting inventarisatie'. Noteer de totale
browsertijd en timings van manifest, metadata, SHA-256, opslag en wachten.
Controleer 46.044 bestanden, geen nieuwe fouten, en 26 bevindingen.

## Praktijktest 3 – exacte vergelijking

Gebruik een tweede PowerShell-terminal of stop de server nadat de
risicoanalyse volledig afgerond is.

```powershell
php -d memory_limit=128M bin/scan-performance.php list
php -d memory_limit=128M bin/scan-performance.php show "NIEUW-SCAN-ID"
php -d memory_limit=128M bin/scan-performance.php compare "OUD-SCAN-ID" "NIEUW-SCAN-ID"
```

Vervang beide voorbeeld-ID's door de werkelijke ID's uit list.
Bij identieke bron/metadata én bevindingen verwachten we
all_applicable_checks_pass=true. Het programma vergelijkt complete
records, dus gewijzigde bestandsmetadata kan een verschil veroorzaken
ook als de SHA-256 en de detectieresultaten gelijk blijven. Onderzoek
verschillen, filter ze niet automatisch weg. Een afwijkend resultaat
krijgt exitcode 3; een onleesbaar/ongeldig rapport krijgt exitcode 2.
Vergelijking is begrensd tot 100.000 records per rapportbestand om
geheugengebruik te beperken.

## Praktijktest 4 – TNG-compatibiliteit

Open de twee bestaande afgeronde TNG-rapporten (CLI Bestand 5 en de
browserscan Bestand 6) en vergelijk deze met dezelfde compare-opdracht.
Gebruik alleen scans met exact hetzelfde mapprofiel HKL en historische
HKL-indicatoren uit. Verwacht 9.847 bestanden, 1.199 afgeronde PHP-kandidaten,
158 bevindingen (0/5/15/138), 1.930 steekproeven, beperkte analysedekking.
De twee hashchecks zijn null/niet van toepassing: TNG gebruikt een
padinventaris zonder bronhashes. Een nieuwe TNG-scan is pas nodig als we
deze alsnog opnieuw willen meten of verschillen aantreffen.

## Interpretatie en beperkingen

- Serverfase-tijden staan cumulatief in progress.json. Batch_compute_ms
  omvat het inlezen van manifest/voortgang, classificatie, metadata,
  volledige SHA-256, recordopslag en overige batchverwerking. De afzonderlijke
  tijden zijn onderdelen van dit totaal, niet op te tellen bij het totaal.
  De laatste checkpoint-write en HTTP-overhead zitten niet in dat server-
  subtotaal. Browser-roundtrip omvat die wel.
- Browsermetingen zijn sessiemetingen in het uitklapbare dashboard;
  opgeslagen checkpointduur in de CLI is niet exact gelijk aan browsertijd
  (bij oudere MediaWiki-scans begint deze pas bij de eerste batch).
- TNG heeft reeds active_seconds voor de risicobatches plus de
  checkpointduur; beide kunnen verschillen door pauzes en HTTP-overhead.
- Gebruik dezelfde bron, instellingen, memory_limit en vergelijkbare
  systeem- en schijfbelasting. Eén run is niet voldoende voor een sluitend
  benchmarkoordeel. Warm/cold cache kan verschil maken.
- Oude MediaWiki-opslag en hervatgedrag zijn niet opnieuw ontworpen; start
  bij onderbreking van die legacy-inventaris liever een nieuwe scan en
  scan nooit gelijktijdig vanuit meerdere tabbladen. TNG's bestaande
  checkpointmechanisme blijft ongewijzigd.
- Volledig verwerkte records of gelijke risicoscores zijn geen garantie
  op malwarevrijheid. De software onderzoekt lokale kopieën; geen
  volledige database, server-, shell- of archiefanalyse.
- Voer geen Git-cycle uit voordat deze validatie is beoordeeld. Scan-
  resultaten blijven privé in storage/scans, buiten Git.
