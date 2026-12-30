# Commit 0003e – Bestand 4a: Binary File Detection Precision

## Doel

De praktijkrapporten van de TNG 15.0.4-kopie bevatten hoge scores bij JPG,
PNG en PDF-bijlagen, onder andere door vermeende korte PHP-tags en backticks.
Die meldingen kunnen echte code bevatten of een toevallige overeenkomst in
binaire gegevens zijn. De bestanden zelf zijn niet in deze ontwikkelomgeving
onderzocht. Geen automatische verwijdering, uitsluiting of schoonverklaring.

De patch volgt op 0003e-4 en vervangt alleen geselecteerde generieke
scannerbestanden, twee eerdere regressieprogramma's en de vaste releasebronlock
met de bijbehorende builder. Een nieuw regressieprogramma, synthetische
structuurfixtures en deze documentatie zijn toegevoegd. PHP-detectie op
gewone benoemde PHP-bestanden en de interne/standaarddistributiepolicy blijven
ongewijzigd. De nieuwe private kandidaatversie is `0.1.0-dev.4a`.

## Detectiemechanisme

De bestaande begrensde begin-/eindprobe blijft in gebruik
(64 KiB totaal voor grotere niet-PHP-bestanden). Bij een gevonden marker
wordt de gehele bron binnen de bestaande limieten van de PHP-engine
geanalyseerd (maximaal 8 MiB, eventueel een geïsoleerde worker).
Voor PNG/JPEG/PDF wordt vervolgens aanvullende structuurcontext toegepast:

| Formaat | Onderbouwde context | Niet verlaagd op basis van structuur |
|---|---|---|
| PNG | IHDR met basisvelden; IDAT-chunkgrenzen, CRC, IEND | Metadata, verkeerde CRC, afgekapt bestand, toegevoegde bytes |
| JPEG | Segmentlengten, frameheader, SOS-scandata, stuffing/restart, EOI | APP/COM-metadata, foutieve grenzen, bytes na EOI |
| PDF | Klassiek xref/startxref/EOF, eenvoudige direct opgegeven streamlengte, herkenbare filter en exact stream-einde | Ongefilterde stream, indirecte lengte, complexe dict/xref, ambigu of toegevoegd materiaal |

De term *bounded-structure* betekent uitsluitend dat de begrensde structurele
voorwaarden voor kalibratie zijn aangetroffen. Het is geen volledige
formaatvalidatie, CRC-authenticatie, decompressie, afbeelding- of PDF-parser.

Een korte, onderbroken marker binnen zo'n regio kan als dubbelzinnig worden
beoordeeld als het volledige onderzoek geen geloofwaardige andere marker of
sterkere score oplevert. Alle gewone tokenregels en tekstuele sterke
indicatoren blijven actief. Een volledige PHP-tag (ook binnen gecomprimeerde
gegevens), plausibele variabelen, aanroepen, uitvoerbare code, een marker in
metadata of achter het formele eindpunt houden een hoge prioriteit. Alleen
de oude korte-tag- en losse-backtickheuristiek wordt bij aantoonbaar zwakke
binaire context minder zwaar gewaardeerd. Bij een PHP-inhoudsscore vanaf 50
wordt de afzonderlijke binaire marker niet laag ingedeeld.

Anders dan vóór dit bestand is een afbeelding met alleen een herkenbare
header onvoldoende voor verlaging. Bij GIF/WebP/TIFF/ICO en complexere
PDF-varianten wordt conservatief geen structurele scoreverlaging toegepast.
Daarom kunnen sommige oude scores ook gelijk blijven of stijgen.

Nieuwe rapportvelden:
- `binary_format`: formaatindicatie; PDF blijft onderscheiden van image_signature.
- `binary_structure`: begrensde structuur, onbevestigd of trailing-data.
- `binary_marker_region`: regio van de relevante marker (indien vastgesteld).
- `binary_marker_offset`: byte-offset vanaf 0: eerste niet-afgewaardeerde
  marker, anders eerste marker; niet aanwezig bij onbesliste structuur.
- `binary_marker_quality`: bestaande categorie; `ambiguous` is nog altijd
  een handmatig controlepunt.
- `detection_revision`: versie van het risicocheckpoint; een onafgeronde scan
  van een vorige detectieversie moet opnieuw worden gestart. Afgeronde
  historische rapporten blijven leesbaar.

Er worden geen bronfragmenten uit de onderzochte bestanden in deze
bewijsvelden opgenomen. De scanner leest, voert niet uit en wijzigt de
bronbestanden niet.

## Bekende beperkingen

- Grote niet-PHP-bestanden blijven steekproefmatig gecontroleerd.
  Een marker buiten beide samples leidt niet automatisch tot volledige analyse.
- Geen decompressie, PDF-JavaScript-, embedded-bestanden-, encryptie-,
  shell-, database- of serveranalyse; niet alle JPEG/PNG/PDF-varianten
  worden als structureel herkenbaar beoordeeld.
- Ook een valide container kan kwaadaardige inhoud bevatten. Een lage score
  of 100% voortgang is nadrukkelijk geen schoonverklaring.
- De fixtures testen byte- en containergrenzen; ze zijn geen afbeelding-
  of PDF-renderingtests. Ze worden nooit uitgevoerd of in een viewer geopend.

## Installatie en validatie

Stop eerst de bestaande lokale server (Ctrl+C). Pak de patch met behoud van
mappen uit in het ontwikkelproject waarin 0003e-4 al geïnstalleerd is.
Bevestig alleen vervanging van de bedoelde bestanden. De oude tijdelijke
releasekandidaat blijft onveranderd; overschrijf deze niet.

Voer in PowerShell vanuit de ontwikkelhoofdmap uit:

```powershell
php -d memory_limit=128M tests/TNGBinaryPrecisionRegression.php
php -d memory_limit=128M tests/TNGPrecisionCalibrationRegression.php
php -d memory_limit=128M tests/TNGBatchRiskRegression.php
php -d memory_limit=128M tests/TNGPrecisionIntegrationRegression.php
node --test tests/TNGReleaseBuilderRegression.js
node bin/tng-release-builder.js check
```

De nieuwe binaire regressiesuite bevat 37 tests. De eerdere
kalibratieregressie behoudt 35 tests; de batchsuite heeft 29 tests
(27 bestaande en twee voor checkpointversies). Een worker- of linktest
kan worden overgeslagen als de omgeving die functie niet ondersteunt.
Controleer SKIP-redenen en stop bij elke echte fout.

De Node-builder is gevalideerd met de samengestelde en vastgelegde bronversie:
19/19 regressies geslaagd, 36 bronnen gecontroleerd, een schone kandidaat
met 42 bestanden gebouwd en geverifieerd. PHP en Windows PowerShell waren
in de ontwikkelomgeving niet beschikbaar. De PHP-suites, werkelijk gedrag
op de mediabestanden en lokale starttest moeten nog op de werkcomputer
worden uitgevoerd.

## Nieuwe private kandidaat

Na geslaagde regressies:

```powershell
$candidate = (node bin/tng-release-builder.js build --path-only)
if ($LASTEXITCODE -ne 0) { throw 'Bouwen mislukt.' }
$candidate
node bin/tng-release-builder.js verify "$candidate"
if ($LASTEXITCODE -ne 0) { throw 'Integriteitscontrole mislukt.' }
& (Join-Path $candidate 'start-tng.cmd') -CheckOnly
```

Verwacht dezelfde 36 bronnen, 21 classes en 42 kandidaatbestanden.
Versie `0.1.0-dev.4a`, openbare release geblokkeerd.
Start pas na succesvolle preflight:

```powershell
& (Join-Path $candidate 'start-tng.cmd')
```

Start een nieuwe scan van exact dezelfde lokale TNG 15.0.4-back-up,
met standaardprofiel en zonder historische HKL-incidentopties. Vergelijk
met het vorige standaardrapport: 9.847 bestanden, 158 bevindingen
(0 kritiek, 5 hoog, 15 middel, 138 laag). De telling is een referentie,
geen voorspelling: de nieuwe detectie kan resultaten wijzigen.

Bekijk in het nieuwe rapport alle JPG/JPEG, PNG en PDF-bevindingen,
vooral de eerder gemelde vier mediabestanden. Deel alleen relatieve
paden, scores, markercontext en dekking; geen broninhoud, database,
privérapporten of volledige scans via Git.

## Status

Geen Git-commit, geen distributie-ZIP voor eindgebruikers en geen publicatie.
De licentie en distributietoestemming blijven openstaande voorwaarden voor
Bestand 5. De verstrekte ZIP is een ontwikkelpatch, geen release.
