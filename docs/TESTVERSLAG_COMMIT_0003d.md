# Testverslag Commit 0003d – TNG Scanner Foundation

Project: HKL Website Forensics Suite

Datum: 30 december 2026

Status: praktijkvalidatie bevestigd door de beheerder; gezamenlijke
eindregressies en Git-cycle nog lokaal uit te voeren.

## Testbasis

- Startpunt: commit 3c9bdce (Commit 0003c.1 – Precision Detection Engine).
- Lokale Windows-installatie, PHP 8.4.22 in de eerder gemelde omgeving.
- Testbron MediaWiki: stabiele lokale HKL-back-up.
- Testbron TNG: lokale HKL-back-up van 7 juli 2026, versie 15.0.4,
  HKL-mapprofiel, historische HKL-incidentindicatoren uit voor de
  vergelijkbare scans. Dit is niet de actuele productie-installatie.
- Resultaten hieronder zijn gebaseerd op de door de beheerder gemelde
  testuitvoer, screenshots en JSON-vergelijkingen. Geen nieuwe
  scan van de echte website is uitgevoerd voor dit verslag.

## Ontwikkelvalidatie

| Bestand | Controle | Gerapporteerde status |
|---|---|---|
| 1 | Herkenning TNG 15.0.4, detectieregressie | 19/20 geslaagd, 1 symlink-test overgeslagen, 0 mislukt. |
| 2 | 23 directe hoofdmappen in HKL-profiel | 23 bekend, 0 onbekend; OS-afhankelijke link-/Unix-tests overgeslagen. |
| 3 | Metadata-praktijkscan | 9.847 verwerkt; 24 bevindingen, 0 kritiek/hoog, 6 middel, 18 laag. Uitsluitend metadata en beperkte .htaccess-controle. |
| 4 | Gedeelde PHP-engine en platformcontext | 47/48 geslaagd, 1 symlink-test overgeslagen, 0 mislukt. |
| 4a | TNG-precisiekalibratie | Geïnstalleerd; nadien geïntegreerde praktijkvalidatie. Afzonderlijke eindtelling van de regressies nog te verzamelen. |
| 5 | Batchverwerking, opslag, voortgang en hervatten | 26/27 geslaagd, 1 symlink-test overgeslagen, 0 mislukt. |
| 6 | TNG-dashboard en platformkeuze | Regressietest, opgeslagen rapport openen en browserworkflow bevestigd. |
| 6a | Prestatievalidatie en optimalisatie | Volledige vergelijkingen op MediaWiki en TNG geslaagd (zie hieronder). |
| 6b | Unified Dashboard & Shared CSS | 32/32 JavaScript-tests op Windows; beheerder bevestigde beide praktijktests. |
| 7 | Gecombineerde releasecontrole | Voorbereid; totaaltelling nog lokaal te bevestigen. |

Een SKIP door het ontbreken van testsymlinks of Unix-specifiek gedrag op
Windows is geen geslaagde test. De centrale eindcontrole telt hem apart.
Deze tabel bevat historische testuitvoeren en niet één nieuw totaal van
alle suites; tel de rijen daarom niet op.

## Praktijkresultaten

| Kenmerk | MediaWiki | TNG 15.0.4 |
|---|---:|---:|
| Verwerkte records | 46.044 | 9.847 |
| Kritiek | 1 | 0 |
| Hoog | 1 | 5 |
| Middel | 3 | 15 |
| Laag | 21 | 138 |
| Totaal | 26 | 158 |
| Mislukte risicorecords bij de vergelijkingen | 0 | 0 |
| Afgeronde PHP-kandidaten | Niet afzonderlijk gerapporteerd | 1.199 |
| Onvolledige PHP-analyses | Niet afzonderlijk gerapporteerd | 0 |
| Steekproefsgewijze probes | Niet afzonderlijk gerapporteerd | 1.930 |
| Volledige bronbestand-SHA-256 in inventaris | Ja, bevestigd | Niet van toepassing |
| Dekkingsstatus | Geen afzonderlijke volledige teller | Beperkt |

De 24 meldingen tijdens de TNG-metadatascan zijn niet rechtstreeks
vergelijkbaar met de 158 bevindingen na volledige integratie: de tweede
scan gebruikt aanvullende inhouds- en andere bestandscontroles. De vijf
hoge TNG-meldingen vragen individuele beoordeling; het ontbreken van
kritieke meldingen bewijst geen veilige installatie.

## MediaWiki – prestatie en regressievergelijking 6a

De beheerder vergeleek twee scans van dezelfde lokale bron.
Voor en na zijn respectievelijk de referentie met 415 seconden
en de geoptimaliseerde scan met 50 seconden inventarischeckpointduur.

| Maatstaf | Voor | Na |
|---|---:|---:|
| Inventarischeckpointduur | 415 s | 50 s |
| Risicocheckpointduur | 38 s | 38 s |
| Bevindingen | 26 | 26 |
| Records | 46.044 | 46.044 |

De gemeten inventarischeckpointduur nam in deze vergelijking met 88,0%
af (ongeveer 8,3 keer zo snel). De browsermeting van de nieuwe inventaris
was 50,65 s. De nieuwe servermeting bevatte 28,81 s metadata inclusief
MIME, 5,00 s volledige SHA-256 en 43,90 s cumulatieve batchverwerking
(exclusief laatste checkpoint-write). Hoogst gemeten batchgeheugen:
24 MiB. Dit zijn deels overlappende tijdmetingen en geen losse optelbare
fasen bovenop de gemeten totale batchduur.

Alle 11 vergelijkingschecks waren true: gelijke checkpointtellingen en
paden, geen dubbele inventaris- of bevindingpaden, volledig gelijke
inventarisrecords, volledige SHA-256-dekking, gelijke hashes per bestand,
gelijke bevindingrecords en ernsttotalen, gelijke instellingen en
gerapporteerde dekking.

## TNG – prestatie en regressievergelijking 6a

De relevante vergelijking gebruikt voor en na hetzelfde HKL-mapprofiel
en historische HKL-indicatoren uit. Een eerdere vergelijking met een
standaardprofiel was terecht niet volledig gelijk; die meting wordt hier
niet als bewijs voor regressiegelijkheid gebruikt.

| Maatstaf | Voor | Na |
|---|---:|---:|
| Inventarischeckpointduur | 12 s | 7 s |
| Risicocheckpointduur | 148 s | 18 s |
| Actieve risicobatchtijd | 68,80 s | 13,10 s |
| Records | 9.847 | 9.847 |
| Bevindingen | 158 | 158 |
| Steekproeven | 1.930 | 1.930 |

De gemeten checkpointduur van de risicoanalyse daalde met 87,8%
(ongeveer 8,2 keer zo snel). De actieve tijd daalde met ongeveer 81,0%.
Alle 9 toepasselijke vergelijkingschecks waren true. Twee SHA-256-checks
waren null/niet van toepassing, omdat TNG een padinventaris heeft.
Gelijke rapportrecords zijn dus geen bewijs van identieke broninhoud.

Voor beide vergelijkingen geldt: checkpointduur is geen zuivere CPU-tijd.
Cache, schijfprestaties, browserwachttijd, pauzes en systeemlast kunnen
verschillen. Geen gegarandeerde versnellingsfactor voor andere systemen.

## Gecombineerde eindvalidatie

Uitvoeren in de projecthoofdmap:

```powershell
node bin/validate-release.js
```

De runner gebruikt 13 PHP-regressiebestanden, drie bestaande
JavaScript-testbestanden, syntaxiscontroles van 45 PHP- en 9 JavaScript-
bestanden, en vraagt geen echt scanpad. De vorige 32/32 JavaScript-tests
zijn bevestigd; nieuwe gezamenlijke aantallen zijn nog niet gerapporteerd.

| Eindcontrole | Status |
|---|---|
| Gecombineerde PHP-syntaxis en regressies | Nog lokaal uitvoeren |
| Gecombineerde JavaScript-syntaxis en regressies | Nog lokaal uitvoeren (32/32 eerder bevestigd) |
| Beide dashboards in praktijk gebruiken | Geslaagd, bevestigd door beheerder |
| Controle SKIP-redenen en eventuele afwijkingen | Nog lokaal beoordelen |
| Git-diff, uitgesloten opslagpaden, commit en push | Nog lokaal uitvoeren |

De runner van bestand 7 is in de bouwomgeving gecontroleerd op JavaScript-
syntaxis, 9 parserasserties (inclusief echte Node TAP-uitvoer), en een
gesimuleerde PHP-run met echte 32 Node-tests. Succes met skip, testfout
en ontbrekend testbestand zijn gecontroleerd. PHP zelf is daar niet
beschikbaar, dus de volledige echte eindtest moet op de Windows-computer
van de beheerder worden uitgevoerd. Vul de nieuwe totalen pas na afloop
in; geen onbevestigde tests als geslaagd registreren.

## Conclusie

De lokale ontwikkelvalidatie laat zien dat TNG en MediaWiki hun eigen
analysecontext gebruiken, met een gezamenlijke dashboardstijl en
behoud van de eerder vergeleken bevindingen. Dit is geen onafhankelijke
beveiligingsaudit of schoonverklaring van TNG 15.0.4, de actuele live
installatie of MediaWiki. Individuele meldingen, dekking, betrouwbare
referentiebestanden en extern incidentonderzoek blijven relevant.
