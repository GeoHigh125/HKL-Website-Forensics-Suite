# Commit 0003d – Bestand 6b: Unified Dashboard & Shared CSS

Datum: 30 december 2026

## Doel

MediaWiki en TNG hebben dezelfde vormgeving en rapportopbouw. De gedeelde
onderdelen kunnen ook bij toekomstige platformmodules worden toegepast.
De scan- en detectielogica uit de eerdere bestanden blijft intact.

- Gedeelde navigatie, kleuren, knoppen, kaarten, voortgangsbalken en tabel.
- Brede scanpad-invoer, met responsieve indeling.
- Risicotellers en dezelfde vier rapportkolommen: ernst/score, bestand,
  categorie/reden, indicatoren/context.
- Filter op ernst en 25 bevindingen per pagina. TNG gebruikt zoals voorheen
  de bestaande gepagineerde API. MediaWiki gebruikt de al volledig
  opgehaalde resultaten en filtert/pagineert die uitsluitend in de browser.
- Uitklapbare onderliggende bevindingen; tekst wordt veilig als tekst
  weergegeven, niet als HTML.
- De MediaWiki-prestatiemeting uit 6a blijft aanwezig. TNG toont eigen
  actieve batchtijd en checkpointduur voor zover deze beschikbaar zijn.
- Platformspecifieke analysedekking blijft behouden. MediaWiki heeft
  SHA-256-inventarisrecords en rapporteert nog geen volledige telling van
  alle geanalyseerde PHP-kandidaten/probes. TNG heeft een padinventaris
  zonder SHA-256 en rapporteert de eigen gedetailleerde dekkingstellers.
  Onbekende gegevens krijgen geen verzonnen waarde nul.
- De TNG-functies pauzeren, hervatten en opgeslagen rapporten openen
  blijven ongewijzigd. MediaWiki krijgt in deze stap geen hervatfunctie.
- Een mislukte MediaWiki-rapportaanvraag wordt expliciet als fout getoond,
  niet als een leeg succesvol rapport. Extra controle op het aantal geladen
  bevindingen ten opzichte van de risicotelling.
- De PHP-backend, API-contracten, detectoren, scores, scanbestanden,
  batchgroottes en de adaptieve inventarisengine zijn niet gewijzigd.

## Bestanden

| Bestand | Actie |
|---|---|
| public/index.php | Vervangen (MediaWiki-view) |
| public/tng.php | Vervangen (TNG-view) |
| public/assets/css/dashboard.css | Nieuw (gedeelde stylesheet) |
| public/assets/css/tng-dashboard.css | Vervangen door compatibiliteitsimport naar de gedeelde stylesheet |
| public/assets/js/dashboard-ui.js | Nieuw (gedeelde rapportweergave en formattering) |
| public/assets/js/scan-dashboard.js | Vervangen (MediaWiki-presentatie, behoud prestatiemeting) |
| public/assets/js/tng-dashboard.js | Vervangen (gedeelde presentatie; runner behouden) |
| public/assets/js/risk-engine.js | Vervangen (beperkte foutafhandeling bij ongeldige rapportrespons; bestaande endpoints en batchgrootte behouden) |
| resources/views/dashboard_header.php | Nieuw |
| resources/views/dashboard_findings.php | Nieuw |
| tests/UnifiedDashboardRegression.js | Nieuw |
| docs/UNIFIED_DASHBOARD_0003d_6b.md | Nieuw |

## Installatie

Voorwaarde: bestanden 1 t/m 6a van commit 0003d zijn geïnstalleerd.
Dit pakket bevat uitsluitend gewijzigde en nieuwe bestanden voor 6b.

1. Stop de lokale PHP-server met Ctrl+C in de terminal.
2. Controleer eventuele eigen aanpassingen aan de bestaande bestanden
   in bovenstaande tabel en bewaar deze zo nodig.
3. Pak het ZIP-bestand direct uit in
   D:\Development\HKL-Website-Forensics-Suite, dus niet in een nieuwe
   submap. Overschrijf de in de tabel genoemde bestanden.
4. Voer de PHP-syntaxcontrole uit vanuit de projecthoofdmap:

```powershell
php -l public/index.php
php -l public/tng.php
php -l resources/views/dashboard_header.php
php -l resources/views/dashboard_findings.php
```

Voer de bestaande regressies uit:

```powershell
php -d memory_limit=128M tests/TNGDashboardRegression.php
php -d memory_limit=128M tests/ScanPerformanceRegression.php
```

Als Node.js al beschikbaar is, voer ook deze tests uit:

```powershell
node --test tests/UnifiedDashboardRegression.js tests/TNGDashboardBrowserRegression.js tests/ScanPerformanceBrowserRegression.js
```

Verwacht: 32 JavaScript-tests geslaagd (9 nieuw, 23 bestaand).
Geen aparte npm-installatie nodig voor deze tests.

5. Start de lokale PHP-server en vernieuw de browser met Ctrl+F5:

```powershell
php -S 127.0.0.1:8080 -t public
```

Gebruik deze tool uitsluitend lokaal; niet op de publieke webserver.

## Praktijkcontrole

### TNG: eerder opgeslagen rapport openen (geen nieuwe scan nodig)

Open http://127.0.0.1:8080/tng.php en kies Bestaande scan openen of hervatten.
Vul in:

    HKL-TNG-20261230-070528-6637e6787c

Controleer bij deze specifieke HKL-scan op de kopie van TNG 15.0.4:

- 9.847 bestanden, HKL-mapprofiel, incidentindicatoren uit.
- 0 kritiek, 5 hoog, 15 middel, 138 laag, samen 158.
- 1.199 van 1.199 PHP-kandidaten afgerond; 1.930 steekproefsgewijze probes.
- Filter Hoog toont 5 bevindingen; filter Alle toont 25 per pagina.
- Volgende/Vorige werken; de telling blijft 158.
- Prestatiemeting toont daadwerkelijk opgeslagen waarden.

### MediaWiki: nieuwe scan van dezelfde lokale kopie

Open http://127.0.0.1:8080/ en controleer het scanpad:

    E:\back_HKL_Public_2026-07-07\historischekringlosser.nl\public_html\wiki1

Verwacht bij ongewijzigde bestanden en instellingen:

- 46.044 bestanden, 26 bevindingen (1 kritiek, 1 hoog, 3 middel, 21 laag).
- De inventarisatie en risicoanalyse bereiken 100%.
- De prestatiemeting van 6a is beschikbaar.
- Alle ernstniveaus levert 25 resultaten op pagina 1 en 1 op pagina 2.
- Filter Hoog toont één rij. Het totaal blijft 26.

Vergelijk de nieuwe scan met de eerder gevalideerde 6a-scan:

```powershell
php -d memory_limit=128M bin/scan-performance.php compare "HKL-20261230-065732-6316" "NIEUW-SCAN-ID"
```

Controleer all_applicable_checks_pass. Bij andere tellingen of hashes
eerst de scanbron en instellingen controleren; bij ongewijzigde input
een verschil onderzoeken. Pas na praktijkvalidatie de documentatie
en Git-cycle van commit 0003d afronden.

## Validatie van het pakket

- 32/32 Node-regressietests geslaagd in een samengestelde testmap met
  de ongewijzigde 6a-inventarisengine en 23 bestaande tests.
- Statische controle op unieke HTML-ID's, bijbehorende labels,
  JavaScript-elementverwijzingen, gedeelde CSS en PHP-delimiters geslaagd.
- PHP-runtime en een werkend Chromium-executable zijn niet beschikbaar
  in de bouwomgeving. Volledige PHP-lint, live API-integratie en visuele
  browsercontrole moeten daarom nog op de lokale Windows-installatie
  worden bevestigd. De Node-tests gebruiken gesimuleerde DOM/API's.
- Deze wijziging is geen aanvullende malwareanalyse of schoonverklaring.
