# Commit 0003e — Bestand 4c: Binary Content Verification

## Doel

De zelfstandige TNG-kandidaat 0.1.0-dev.4b meldde 0 kritiek, 75 hoog,
15 middel en 68 laag (158 bevindingen; 9.848 bestanden). De vorige
4a-kandidaat meldde 86 hoog, 15 middel, 57 laag (158; 9.847 bestanden).
De eerste 25 hoge meldingen bevatten één PHP-bestand, 14 PNG-bestanden
en 10 JPEG-bestanden. Eén JPEG had trailing-data; tien meldingen
verwezen naar backticks. Dat zijn aanwijzingen, geen bewijs van
uitvoering of malware. Het verschil van één inventarisbestand is nog
niet opgehelderd.

4c maakt **aanvullende feitelijke verificatie** mogelijk. Er wordt
nog geen scorekalibratie of automatische schoonverklaring ingevoerd.
De tool rapporteert de actuele bytes van bestanden uit de bestaande
afgeronde scan, niet de bytes die de scanner historisch heeft gezien.
De oorspronkelijke runtime, bronlock, releaseversie, scores en
scanbestanden blijven ongewijzigd. De tool is geen onderdeel van de
zelfstandige distributie.

## Installatie

Pak de drie mapdelen van de ontwikkelpatch uit in
D:\Development\HKL-Website-Forensics-Suite, naast de bestaande 4b.1.
Er worden alleen drie nieuwe bestanden toegevoegd:

- bin/tng-binary-verify.js
- tests/TNGBinaryVerificationRegression.js
- docs/TNG_BINARY_CONTENT_VERIFICATION_0003e_4c.md

Vereist Node.js 20+ (alleen ingebouwde modules). De tool gebruikt
geen PHP, netwerk, browser, externe decoder, renderprogramma of
software-installatie. Stop de standalone server en laat de bronkopie
en afgeronde scanbestanden tijdens de verificatie ongewijzigd.
Gebruik geen actieve website of bronmap met andere schrijvende
processen.

## Lokale regressie

In PowerShell vanuit de ontwikkelrepository:

```powershell
node --test tests/TNGBinaryVerificationRegression.js
```

Verwacht: 31 tests, waarvan de symlinktest op Windows bij gebrek aan
bevoegdheden kan worden overgeslagen. Geen veiligheidsinstellingen
wijzigen. Alle fixtures zijn kleine, zelfgemaakte bytes, zonder
uitvoerbare achterdeurconstructies; ze worden niet uitgevoerd. De
grote-bestandstest gebruikt een tijdelijk begrensd testbestand.
Bij een antiviruswaarschuwing stoppen en de waarschuwing onderzoeken;
deze patch is niet met Microsoft Defender getest.

## Bestaande scan opnieuw controleren

De kandidaatmap uit het vorige gesprek was
C:\Users\GEBRUI~1\AppData\Local\Temp\hkl-tng-candidate-UqNBeR.
Gebruik de map met de daadwerkelijk afgeronde scan; pas deze regels
aan als Windows een andere map heeft gebruikt.

```powershell
$candidate = Join-Path $env:TEMP 'hkl-tng-candidate-UqNBeR'
$scan = Join-Path $candidate 'storage\scans\HKL-TNG-20261230-140849-877b3941c9'
$source = 'E:\back_HKL_Public_2026-07-07\historischekringlosser.nl\public_html\genealogie'
Test-Path -LiteralPath $scan
```

Als dit True oplevert, voer dan uit:

```powershell
node bin/tng-binary-verify.js verify "$scan" "$source"
```

De standaard JSON-uitvoer toont alleen geaggregeerde cijfers,
scan-ID, versie, anonieme statussen en beperkingen: geen absolute of
relatieve bestandspaden, persoonsnamen, inhoud, beeldgegevens,
bronhashes of ruwe fragmenten. Deze samenvatting kan worden gedeeld.
Geen bestanden worden automatisch opgeslagen.

Optioneel lokaal detailrapport met relatieve paden, offsets, oorspronkelijke
score en feitelijke metingen. Deel het niet onbewerkt: paden kunnen
persoonsnamen bevatten. Schrijf het uitsluitend buiten de TNG-bronmap
en buiten de verifieerbare zelfstandige kandidaat, bijvoorbeeld in
een tijdelijke map.

```powershell
$detail = Join-Path $env:TEMP 'HKL-TNG-4c-private-details.json'
node bin/tng-binary-verify.js verify "$scan" "$source" --details |
    Set-Content -LiteralPath $detail -Encoding utf8
```

Dit is alleen een lokaal rapport; geen automatische verwerking of upload.
Een ontbrekende oude scan wordt niet gereconstrueerd. Bij een fout
in de integriteitscontrole wordt het rapport niet gerepareerd.

## Verschil van één inventarisbestand

Als de 4a-kandidaatmap en het oude scanrapport nog bestaan:

```powershell
$oldId = 'HKL-TNG-20261230-131534-ace38f3c08'
$oldScan = Get-ChildItem -Path (Join-Path $env:TEMP 'hkl-tng-candidate-*\storage\scans') -Directory -ErrorAction SilentlyContinue |
    Where-Object Name -eq $oldId | Select-Object -First 1
if ($oldScan) {
    node bin/tng-binary-verify.js compare "$($oldScan.FullName)" "$scan"
}
```

Desgewenst voeg lokaal aan de laatste node-opdracht **--details** toe
om de toegevoegde en verdwenen relatieve paden te zien. Deel alleen
het nodige, zonder persoonsgegevens. De vergelijking controleert
gelijke bronlocatie, TNG-versie, profiel en incidentoptie, inventarishash,
aantal records en opgeslagen rapporten. Gelijke paden bewijzen geen
gelijke bronbestanden: de TNG-inventarismodules slaan geen per-bestand-
hashes op.

## Wat wordt precies gemeten?

- Alleen bevindingen die op PNG/JPEG/PDF wijzen (extensie of de opgeslagen
  formaataanduiding), ongeacht oorspronkelijke ernst. De niet geselecteerde
  bevindingen worden geteld, ook per ernst; zij zijn niet gecontroleerd.
- De opgegeven bronmap moet overeenkomen met de opgeslagen bronmap.
  Lokale absolute paden; geen UNC- of relatieve bron. Controle van
  fysieke bestandspaden, geen symlinks, aliassen of hardlinks. Bestands-
  identiteit, grootte en tijdsmetadata worden voor en na lezen vergeleken.
  Dit is geen beveiligde snapshot tegen gelijktijdige manipulatie.
- Afgeronde inventaris en risicocheckpoint; inventarishash, lengte,
  aantallen, exact rapportprefix (geen automatische truncatie), unieke
  relatieve paden en risicotelling. Eindcontrole leest de scanmetadata en
  records nogmaals. Dit is samenhangcontrole, geen digitale ondertekening
  of authenticiteitsgarantie van de oorspronkelijke scan.
- PNG: begrensde chunkstructuur, CRC, IHDR/PLTE/IDAT/IEND, zlib-
  decompressie met uitvoerlimiet, verwachte gefilterde rijlengten en
  filtertypen (incl. Adam7), resterende bytes na IEND. Gefilterde data
  zijn geen volledig gereconstrueerde pixels; niet alle metadata of
  PNG-inhoud wordt geïnterpreteerd.
- JPEG: frame-, segment- en scanbegrenzing; APP-metadata, COM-commentaar,
  overige header/tabelgegevens, entropy-scanregio en bytes na EOI
  afzonderlijk. Dit is nadrukkelijk geen JPEG-entropydecoder; een
  structurele bevestiging is geen garantie dat de afbeelding geldig is.
- PDF: alleen beperkte klassieke xref/EOF-envelop met rechtstreeks
  aangegeven streamlengten en eenvoudige filteraanduidingen. Complexe
  PDF's worden niet bevestigd. Geen PDF-decodering, actie-analyse,
  ingebedde bestanden, rendering of extractie.
- Ruwe byteparen, volledige tagvormen, echo- en XML-tagvormen, backtick-
  bytes en markerregio's. Dit bewijst geen uitvoering en zegt niet
  automatisch iets over de intentie van de maker. Regio betreft het
  eerste bytepaar, niet de volledige eventuele code. Een gerapporteerde
  backtick-indicator wordt geteld naar de regio van de opgeslagen
  openingsmarker, niet als bewijs dat de backtick zelf in die regio zit.
- De gegevens over de huidige bytes worden niet omgezet in een nieuwe
  risicoscore. Geen enkele bevinding wordt gewist of afgewaardeerd.

### Belangrijkste uitvoervelden

- summary.selected: geselecteerde afbeeldings-/PDF-bevindingen.
- summary.inspected en incomplete: bestanden waarvan de begrensde bytes
  zijn gelezen en gecontroleerd, respectievelijk die niet geheel konden
  worden gelezen. Inspected betekent niet dat structuur/decode bevestigd
  zijn. Unconfirmed structure en decode-status zijn separate tellers.
- summary.structures en decode_status: precieze resultaatsoorten.
- summary.files_with_png_filtered_rows_verified: PNG's met bevestigde
  begrensde rijcontrole (niet schoonverklaard).
- summary.marker_regions / full_tag_regions: aantallen ruwe byteparen
  resp. volledige tagvormen per beginregio; niet aantal unieke bestanden.
- summary.files_with_trailing_data en files_with_trailing_full_php_tag:
  afzonderlijke vervolgcontrole, geen automatisch malwareoordeel.
- summary.reported_marker_regions en reported_backtick_by_region:
  regio van de in het bestaande rapport opgeslagen marker, nu opnieuw
  opgezocht; niet een afzonderlijke verificatie van backtick-uitvoering.
- summary.files_with_reported_marker_not_reproduced: opgeslagen offset
  niet opnieuw aangetroffen; bronwijziging is een mogelijkheid.
- summary.files_with_reported_marker_not_stored: eerder geen offset
  opgeslagen; niet hetzelfde als een mismatch.
- summary.files_with_incomplete_marker_location_count: locatiebudget
  overschreden, hoewel de ruwe aantallen over alle gelezen bytes lopen.
- summary.priority_evidence: dezelfde kerncijfers apart voor hoge en
  kritieke bevindingen; deze worden altijd als eerste onderzocht.
- summary.detail_rows_omitted: door budget niet opgenomen detailrijen.

Vaste limieten: 16 MiB per bronbestand, 512 MiB gelezen brondata
per uitvoering, 500 geselecteerde bestanden, 32 MiB uitgepakte PNG-rijen,
4.096 markerlocaties per bestand; 32 MiB per JSONL-rapport en maximaal
100.000 records. Limieten of ontbrekende gegevens worden gemeld, niet
stilzwijgend als schoon behandeld.

## Uitgevoerde validatie

- Node 31/31 regressietests geslaagd in de ontwikkelomgeving.
- De 24 PNG-bestanden in het eerder aangeleverde public.zip zijn apart
  in het geheugen onderzocht: 24/24 PNG-chunk/CRC-grenzen en begrensde
  gefilterde rijcontroles bevestigd; 22 ruwe openingsparen, allemaal
  in IDAT; 0 volledige ruwe PHP-tagvormen; 0 openingsparen in de
  uitgepakte gefilterde rijen; 0 bytes achter IEND. Geen oorspronkelijke
  afbeeldingsbestanden of privérapporten in deze patch.
- Geen PHP-runtime nodig voor deze aanvullende verificatie; de
  Windows-uitvoering op de volledige genealogie-back-up moet nog
  plaatsvinden. Geen Microsoft Defender-runtime beschikbaar.
- Gecombineerd met de eerdere release- en hygiënetests: 53/53 geslaagd.
  De zelfstandige kandidaat blijft byte voor byte identiek (42 bestanden).
- Geen wijziging van de 4b-detector of releasebronlock. Geen nieuwe
  zelfstandige scanner bouwen; openbare verspreiding blijft geblokkeerd.
  Eerst feiten beoordelen, pas daarna besluiten over eventuele wijziging
  van detectie of gebruikersinterface. Nog geen Git-cycle.
