# Testverslag Commit 0003c.1 — Precision Detection Engine

**Project:** HKL Website Forensics Suite
**Platformmodule:** MediaWiki
**Datum:** 29 december 2026
**Status:** lokaal functioneel gevalideerd; rapporttriage afgerond; bronintegriteit en Git-publicatie afzonderlijk te bevestigen.

## Doel

De precisie van de al bestaande MediaWiki-risicoscanner verhogen, zonder de
originele websitebestanden te wijzigen of een verdachte PHP-bron uit te voeren.
Verbeteringen zijn getoetst aan zowel onschuldige als risicorelevante synthetische
PHP-brontekst en aan een praktijkscan van een lokale installatiekopie.

## Testomgeving en bronverantwoording

- Lokale Windows-ontwikkelomgeving van de HKL-beheerder, met PHP CLI,
  Composer en de aan localhost gebonden PHP-ontwikkelserver.
- MediaWiki-kopie: 46.044 geïnventariseerde bestanden.
- Aanbevolen testlimiet: `memory_limit=128M`. De daadwerkelijke PHP-versie en
  runtime-instellingen van de laatste praktijkscan zijn niet apart vastgelegd.
- Resultaten zijn afkomstig uit de door de beheerder gerapporteerde
  terminaltests, screenshots van het dashboard op 28 en 29 december en de laatst aangeleverde bestanden `findings.jsonl` en `risk-summary.json`.
- Er is geen scan van de actuele online installatie uitgevoerd in dit verslag.
- De eerdere volledige uitvoer van 182 meldingen is voor locatieanalyse
  gebruikt. Zij mag niet als rapport van de laatste meting worden gelezen.

## Ontwikkelstappen

| Bestand | Onderdeel | Validatie |
|---|---|---|
| 1–5b | Detectie- en contextkalibratie | Onderdeel van geteste detectie-engine |
| 6–6b | Tokenizer en integratie | 33/33 regressietests |
| 6c | Memory Management & Large File Protection | 18/18 regressietests; volledige herhaalscan |
| 7 | Precision Location Detection | 50/50 regressietests; 34 meldingen |
| 8 | Finding Deduplication & Score Consistency | 21/21 regressietests; 34 meldingen |
| 9 | Function & Method Call Precision | 54/54 regressietests; 26 meldingen |
| 10 | Eindvalidatie en documentatie | Dit verslag; Git-publicatie afzonderlijk te bevestigen |

## Regressietests

De beheerder heeft voor de uiteindelijke versie **176/176 geslaagde tests**
gerapporteerd.

| Testsuite (in `tests/`) | Beoogd | Gerapporteerd |
|---|---:|---:|
| DetectionTokenizerRegression.php | 33 | 33 |
| DetectionMemoryRegression.php | 18 | 18 |
| DetectionLocationRegression.php | 50 | 50 |
| DetectionFindingRegression.php | 21 | 21 |
| DetectionCallRegression.php | 54 | 54 |
| **Totaal** | **176** | **176** |

De regressies toetsen o.a. synthetische bronvoorbeelden, contextverlaging,
echte en onterechte uploadlocaties, herkenning van onvolledige analyse,
bewaring van evidence, consistentie van batchtellingen, echte functies
versus methoden en de geheugenbegrensde worker.

Het lokale testresultaat is door de beheerder gemeld; op de externe
voorbereidingsomgeving was geen PHP-runtime beschikbaar. De eerdere
codepakketten zijn daar statisch gecontroleerd. De getelde tests vormen
geen uitspraak over de herkenning van alle mogelijke malwarevarianten.

## Praktijkscan

| Risiconiveau | Referentie 6b/6c | Bestand 7 | Bestand 8 | Bestand 9 |
|---|---:|---:|---:|---:|
| Kritiek | 1 | 1 | 1 | 1 |
| Hoog | 35 | 1 | 1 | 1 |
| Middel | 43 | 3 | 3 | 3 |
| Laag | 103 | 29 | 29 | 21 |
| **Totaal** | **182** | **34** | **34** | **26** |

De referentie van 182 meldingen betreft deze kalibratiefase, niet de eerste
risicoscan uit Commit 0003b (68 meldingen, andere versie van de detectieregels).

- Bestand 7: 148 minder locatiegerelateerde meldingen. De vergelijking
  met 182 eerdere rapportregels wees op 74 paden met elk twee uitsluitend
  locatiegerelateerde bevindingen. Dit is een correctie van de
  locatieheuristiek, geen integriteitsbewijs voor elk van die bestanden.
- Bestand 8: het totaal bleef gelijk; de vorige 34 meldingen werden aan
  34 afzonderlijke paden toegeschreven. De winst betreft vooral
  consistentie van evidence, scores en risicotelling.
- Bestand 9: acht minder lage meldingen; de aantallen in de hogere
  ernstcategorieën bleven gelijk. Vergelijking met de oudere referentie bevestigt dat acht lage paden
  niet meer in de laatste uitvoer voorkomen; geen nieuw pad kwam erbij.
  De 22 resterende PHP-scores zijn ongewijzigd en vier eerder ontbrekende
  bestandsnaamscores zijn nu 25. De bronintegriteit is nog niet vastgesteld.
- Totale afname van meldingen: (182 − 26) / 182 = **85,7%**. Dit is
  geen maat voor de malware-detectiegraad of het aantal bewezen schone bestanden.

### Status en tijd, laatste dashboardmeting

| Onderdeel | Zichtbaar resultaat |
|---|---|
| Inventarisatie | completed, 46.044 / 46.044, 100% |
| Inventarisatietijd | 02:00 (twee minuten) |
| Risicoanalyse | completed, 46.044 / 46.044 records, 100% |
| Risicoanalysetijd | Niet afzonderlijk weergegeven / niet gemeten |
| Eindtotaal | 26 |
| Mislukte inventarisrecords | 0 volgens risk-summary.json |
| Unieke relatieve paden | 26 volgens findings.jsonl |
| Gerapporteerde onvolledige analyses | 0 in findings.jsonl |

De beheerder ervaart een snellere scan. Er zijn geen vergelijkbare, afzonderlijke
timings van beide fasen om een betrouwbare versnellingsfactor te berekenen.
Een status completed of 100% betekent dat de batchverwerking de laatste
record bereikte, niet dat ieder bestand inhoudelijk volledig is geanalyseerd.

## Controle van de laatste rapportuitvoer

De aangeleverde laatste samenvatting en bevindingen zijn onderling vergeleken.
Alle aantallen komen overeen met het dashboard: 26 JSONL-regels, 26 unieke
relatieve paden, nul mislukte records, 22 inhoudelijke PHP-bevindingen met
status complete en vier meldingen op bestandsnaam zonder gerapporteerde
onvolledigheid. Geen hoofd- of onderliggende bevinding heeft de status
incomplete. Niet-PHP-bestanden worden niet allemaal inhoudelijk als PHP
geanalyseerd. De bevestiging geldt uitsluitend voor de aangeleverde rapporten.

## Individuele triage

De nieuwste resultaten bevatten onder andere de volgende kandidaten:

| Soort bestand | Ernst / score | Voorlopige duiding |
|---|---|---|
| Eval-benchmark | Kritiek / 130 | Benchmarkcode kan bewust eval gebruiken; integriteit nog niet aangetoond |
| Test voor taintanalyse | Hoog / 100 | Statische-analysetest kan bewust onveilige constructies bevatten; integriteit nog niet aangetoond |
| Lua-procesinterpreter | Middel / 70 | Procesaanroepen kunnen bij Lua-implementatie horen; integriteit nog niet aangetoond |

Alle 26 rapportregels zijn voorlopig getrieerd: vijf hogere meldingen hebben
voorrang, 17 lage meldingen betreffen inhoudelijke patronen en vier lage
meldingen betreffen uitsluitend een bestandsnaamsignaal. Een afzonderlijke
Lua-map met afwijkende naam en parallelle/legacy-achtige programmapaden
verdienen herkomstcontrole. De volledige padgebonden triage is als privé-
werkdocument geleverd, buiten de Git-documentatie. Een programmanaam,
directory of testdoel is nooit voldoende om een bestand goed te keuren.

### Controleprocedure

1. Bewaar het nieuwste `findings.jsonl`, `risk-summary.json` en zo nodig
   `risk-progress.json` privé, samen met de bijbehorende scan-ID.
2. Vergelijk het aantal unieke paden, ernstcategorieën en eventuele
   onvolledige analyses met de dashboardtelling.
3. Groepeer per bestand en noteer alle evidence, de bron van de score en het
   resultaat van de inhoudelijke controle. Begin bij kritiek, hoog en
   onvolledige analyses; werk daarna middel en laag af.
4. Vergelijk verdachte bestanden indien mogelijk met een betrouwbare schone
   distributie van exact dezelfde MediaWiki-, extensie- of bibliotheekversie
   (en de relevante lokale wijzigingen). Vergelijk hashes en inhoud, niet
   uitsluitend de bestandsnaam of wijzigingsdatum.
5. Markeer een melding pas als verklaard nadat de bron en afwijkingen
   inhoudelijk zijn beoordeeld; houd onverklaarde afwijkingen open.
   Verwijder of wijzig geen bronbestanden automatisch.
6. Een offline bestandsscan alleen sluit compromittering niet uit. Een
   afzonderlijke controle van actuele bestanden, database, accounts,
   logbestanden en hostingbeveiliging kan nodig zijn.

## Acceptatiechecklist

- [x] Vijf testsuites, 176/176 geslaagd volgens de beheerder.
- [x] Volledige batchverwerking van 46.044 inventarisrecords zichtbaar.
- [x] Aantallen van de ernstcategorieën tellen op tot 26.
- [x] Geen verdwijning van de hogere ernstcategorieën als groep.
- [x] Laatste samenvatting gecontroleerd: nul mislukte records en geen onvolledige analyses gerapporteerd.
- [x] 26 individuele rapportregels getrieerd; bronintegriteit afzonderlijk open.
- [ ] Verdachte bronnen met een betrouwbare referentie vergelijken en afwijkingen onderbouwen.
- [ ] Git-status, staged wijzigingen, commit en push bevestigen.

## Conclusie

Commit 0003c.1 is functioneel gevalideerd voor de lokale praktijksituatie.
De software is klaar om als ontwikkelbasis te worden vastgelegd. De
resterende forensische dossierbeoordeling is afzonderlijk en mag niet
worden vervangen door een groen testresultaat. Er is geen verklaring
afgegeven dat de MediaWiki-installatie malwarevrij is.
