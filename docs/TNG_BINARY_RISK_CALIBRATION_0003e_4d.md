# Commit 0003e — Bestand 4d: Evidence-based Binary Risk Calibration

## Besluit op basis van de praktijkscan (30 december 2026)

De afgeronde standaard-TNG-scan 15.0.4 (9.848 bestanden) gaf 158
bevindingen: 0 kritiek, 75 hoog, 15 middel, 68 laag. De aanvullende
4c-verificatie selecteerde 105 binaire bevindingen, waarvan 74 hoog
en 31 laag. Alle 105 geselecteerde bestanden zijn binnen het
leesbudget onderzocht. Er zijn geen volledige PHP-openingstags
gevonden in de gecontroleerde ruwe bytes of de gecontroleerde
PNG-filterrijen. Dit is geen uitsluiting van malware.

De 51 PNG-bestanden hadden verifieerbare chunkgrenzen, CRC en
begrensde zlib-filterrijen (geen volledige pixel- of metadata-
analyse). In 14 ervan kwamen openingsparen ook in de filterrijen
voor. JPEG-structuurcontrole decodeert geen entropy-data. PDF-
controle ondersteunt slechts een beperkte envelop. De aanwezigheid
van een kort tekenpaar in gecomprimeerde data is op zichzelf geen
bewijs van uitvoerbare code.

De volgende uitzonderingen blijven in de prioriteitscontrole:

| Uitzondering | Aantal |
| --- | ---: |
| JPEG met bytes na het herkende einde | 4 |
| PNG met opgegeven JPEG-extensie | 1 |
| JPEG met onbevestigde segmentgrenzen | 1 |
| PDF met complexe of indirecte streamlengte | 1 |

De vier trailers bevatten respectievelijk 126.240, 145.091,
197.693 en 55.276 bytes. Ook deze bestanden worden niet automatisch
als veilig, fout-positief of geïnfecteerd beschouwd.

## Ontwerp en grenzen

4d introduceert een aanvullende **controleprioriteit** naast de
oorspronkelijke risicoscore. De bestaande runtime, PHP-detectieregels,
checkpointbestanden, bronlock en standalone versie 0.1.0-dev.4b
blijven ongewijzigd. Geen bevinding wordt verwijderd of herscoord.
De controleprioriteit is nog geen onderdeel van het productdashboard.
Dit is een ontwikkel- en validatiestap vóór een eventuele
runtimekalibratie.

- priority-review: oorspronkelijke hoge of kritieke meldingen,
  niet-verifieerbare of afwijkende binaire gegevens, trailing-data,
  bekende volledige of echo-tagvormen, geregistreerde backtick-
  indicatoren en andere onvolledige/afwijkende context. Ook een
  oorspronkelijke laag/middel-bevinding kan zo prioriteit krijgen.
- context-review: uitsluitend PNG met bevestigde chunk- en CRC-
  grenzen, gecontroleerde begrensde filterrijen, de oorspronkelijke
  marker opnieuw aangetroffen op dezelfde positie binnen IDAT,
  alle ruwe openingsparen binnen IDAT, geen openingspaar in de
  gecontroleerde filterrijen, geen volledige tag of backtickmelding,
  consistente complete oorspronkelijke PHP-analyse, en uitsluitend
  verklaarde zwakke marker- of locatie-indicatoren. Onbekende
  indicatoren, categorieën, contextverlagingen, scoreverschillen,
  onverklaarde inhoudsscores of ontbrekend bewijs blokkeren deze
  indeling. Zelfs deze rij blijft een handmatig controlepunt,
  met de oorspronkelijke ernst, score en indicatieve zekerheid.
- regular-review: overige laag/middel-bevindingen zonder de
  hierboven genoemde prioriteitsredenen.

Geen uitzonderingslijst op naam of map, geen automatische verwijdering,
geen uitsluiting en geen malwarevrijverklaring. De tool bouwt de
indeling opnieuw uit de lokale bron en de afgeronde scan. Zij vertrouwt
geen extern aangeleverde verificatierapporten voor de indeling.

Voor de vier trailers geeft de verificatie aanvullend een beperkt
structuurkenmerk: herkenbare tweede JPEG-envelop aan het begin,
onbevestigde JPEG-header, PNG/PDF-header, opvulling-achtig bytepatroon
of ongeïdentificeerde gegevens. Geen extractie of uitvoering. Zelfs
een tweede herkenbare afbeelding of mogelijke opvulling verlaagt
de controleprioriteit niet.

De uitvoer bevat standaard uitsluitend geaggregeerde cijfers en vaste
redencodes. De matrix toont de oorspronkelijke ernst per nieuwe
controleprioriteit. De waarden original_scores_changed en
findings_removed moeten nul blijven; som van de drie groepen moet
gelijk zijn aan original_findings. De aantallen per reden kunnen
overlappen.

## Installatie

Pak de vier mapdelen van deze ontwikkelpatch uit in
D:\Development\HKL-Website-Forensics-Suite, naast 4c.
Overschrijf uitsluitend bin/tng-binary-verify.js.
Voeg bin/tng-binary-review.js, tests/TNGBinaryReviewRegression.js
en deze documentatie toe. Vereist Node.js 20+ (ingebouwde modules).
Geen nieuwe PHP-, Composer- of Node-afhankelijkheden.

Stop de scanner vóór de controle zodat de scanbron en opgeslagen
resultaten stabiel blijven. Gebruik een lokale, stabiele kopie.
De patch hoeft niet in de tijdelijke standalone kandidaat te worden
geplaatst; deze kandidaat hoeft niet opnieuw gebouwd te worden.

## Regressietest

In PowerShell vanuit de ontwikkelrepository:

```powershell
node --test tests/TNGBinaryVerificationRegression.js tests/TNGBinaryReviewRegression.js
```

Verwacht 67 tests (31 + 36) waarvan de symlinktest op Windows bij
ontbrekende bevoegdheden kan worden overgeslagen. In de lokale
ontwikkel-fixture onder Node.js 24.24.0: alle 67 geslaagd.
Samen met de bestaande releasebuilder- en distributiehygiënetests:
89/89 geslaagd, geen overslagen op dit testsysteem.
De 42 bestanden van twee schone kandidaten (vóór en ná 4d)
zijn byte voor byte identiek. De builder verifieerde beide
kandidaten; versie bleef 0.1.0-dev.4b. Geen PHP-regressies
uitgevoerd in deze omgeving; er zijn geen PHP-wijzigingen.
Er zijn uitsluitend synthetische, niet-uitvoerbare testgegevens.
Microsoft Defender is hier niet beschikbaar; bij een waarschuwing
stoppen en deze onderzoeken, niet de bescherming uitschakelen.

## Bestaande scan opnieuw controleren

```powershell
$candidate = Join-Path $env:TEMP 'hkl-tng-candidate-UqNBeR'
$scan = Join-Path $candidate 'storage\scans\HKL-TNG-20261230-140849-877b3941c9'
$source = 'E:\back_HKL_Public_2026-07-07\historischekringlosser.nl\public_html\genealogie'
Test-Path -LiteralPath $scan
```

Als dit True oplevert, voer dan uit:

```powershell
node bin/tng-binary-review.js review "$scan" "$source"
```

Stuur uitsluitend de geaggregeerde JSON-uitvoer terug.
Er is geen nieuwe volledige scan nodig. De tool leest de geselecteerde
bronbestanden opnieuw binnen dezelfde limieten als 4c, controleert
de opgeslagen inventaris en risicotelling en wijzigt niets.

Optioneel lokaal met details (alle oorspronkelijke bevindingen,
ook de niet-binaire). De rijen bevatten relatieve paden; deze kunnen
persoonsgegevens bevatten en moeten niet onbewerkt gedeeld worden.

```powershell
$review = node bin/tng-binary-review.js review "$scan" "$source" --details |
    Out-String | ConvertFrom-Json
$review.rows | Where-Object { $_.trailing_bytes -gt 0 } |
    Select-Object binary_original_number, format, trailing_bytes,
        @{Name='Trailer';Expression={$_.trailing_evidence.status}},
        original_severity, review_band | Format-List
```

De tweede opdracht toont alleen de anonieme trailerkenmerken;
binary_original_number is het rijnummer uit de 4c-verificatie.

## Openstaande validatie

De definitieve indeling op de HKL-back-up moet nog lokaal worden
gemeten; er worden geen aantallen voor de nieuwe groepen voorspeld.
De padinventaris bevat geen historische per-bestand-hashes; de
verificatie betreft uitsluitend de huidige bytes. Ook geverifieerde
PNG-filterrijen zijn geen volledige inhoudsanalyse. JPEG- en PDF-
controle blijven beperkt. De extra inventarisrij tussen 4a en 4b
is voor zover bekend nog niet verklaard. De oorspronkelijke rapporten
blijven de leidende vastlegging totdat de kalibratie inhoudelijk is
goedgekeurd. Geen Git-cycle of publieke release in deze stap.
