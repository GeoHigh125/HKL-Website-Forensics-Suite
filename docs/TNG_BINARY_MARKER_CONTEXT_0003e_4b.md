# Commit 0003e — Bestand 4b.1: Safe Regression Fixtures & Distribution Hygiene

Dit pakket vervangt de eerdere ontwikkelpatch 4b volledig. De vier runtime-
en builderbestanden zijn byte voor byte dezelfde als in 4b; alleen de
ontwikkeltests en deze documentatie zijn aangepast. De zelfstandige
kandidaat blijft versie 0.1.0-dev.4b (geen nieuwe detectierevisie).

## Veiligheidsmelding en herstel

Microsoft Defender identificeerde in de eerdere ZIP het regressiebestand
TNGBinaryMarkerContextRegression.php als achterdeur. Het testbestand bevatte
een uitvoerbare achterdeurconstructie als tekstuele testdata. Die concrete
constructie is verwijderd, niet gecodeerd of verhuld. De vervanging gebruikt
alleen een volledige PHP-tag met vaste numerieke uitvoer, zonder invoer,
dynamische code-uitvoering, externe toegang of opdrachtuitvoering. De test
controleert nu tagherkenning en hoge markerprioriteit, niet de specifieke
achterdeurconstructie. De afzonderlijke tekstuele IOC-test blijft behouden.
Losse herkenningsfragmenten hebben geen complete aanroep of opdracht; deze
worden uitsluitend als data beoordeeld. De reguliere detectieregels zijn
niet versoepeld. De testdata worden nooit uitgevoerd. Dit is een wijziging
van testdekking, geen ongewijzigde end-to-end achterdeurtest.

Verwijder het eerder geblokkeerde ZIP-bestand indien het nog aanwezig is;
herstel niets uit quarantaine. Houd antivirusbeveiliging actief, voer de
gevraagde controle van het systeem uit en behandel nieuwe waarschuwingen
als blokkade. Geen antivirusuitsluiting, geen omzeiling. Er is hier geen
Defender-runtime beschikbaar, dus het nieuwe pakket is niet door Defender
beoordeeld en er kan geen malwarevrijverklaring worden gegeven.

De nieuwe Node-regressie controleert de bestaande vaste bronlijst, bouwt
met onschadelijke ontwikkelbestanden in een aparte tijdelijke projectmap,
vergelijkt de kandidaatbestanden byte voor byte met een basisbuild, en
weigert een kandidaat waarin naderhand een ontwikkeltest wordt toegevoegd.
De ontwikkeltests, fixtures, documentatie en lokale scanrapporten horen
niet in de zelfstandige distributie. De bestaande releaseblokkade blijft.


## Aanleiding

De TNG 15.0.4-praktijkscan met de private kandidaat 0.1.0-dev.4a
leverde dezelfde 158 bevindingen als 0.1.0-dev.4, maar de ernstverdeling
verschoof van 5 hoog / 138 laag naar 86 hoog / 57 laag (0 kritiek en 15
middel bleven gelijk). De eerdere structurele scorekalibratie was op
bepaalde punten te streng.

Onderzoek van de aangeleverde lokale public.zip:
- 27 bestanden, 24 PNG's.
- Alle 24 PNG's hebben de gecontroleerde chunkgrenzen en CRC's, een
  volledig decodeerbare IDAT-zlib-stroom met verwachte rijgrootten en
  filterbytes, en geen bytes achter IEND. Dit is geen malwarevrijverklaring.
- 22 ruwe korte openingsbyteparen in de PNG-data; geen volledige PHP-tag
  in ruwe PNG-bytes en geen korte of volledige tag in de gedecomprimeerde
  gefilterde beeldgegevens.
- De drie gemelde pictogrammen hebben exact dezelfde gecomprimeerde
  beeldgegevens; de twee Apple-bestanden zijn byte voor byte identiek.
- Per bestand zijn vier korte openingsbyteparen in IDAT gevonden. De
  decisive offset uit 4a kwam overeen met een willekeurig bytepaar dat
  later een onvolledig functiefragment bevatte. Op een andere positie
  volgde een los variabelfragment. De gecomprimeerde bytes zijn geen
  samenhangende tekstuele PHP-aanroep.

Het praktijkonderzoek is uitsluitend lokaal en statisch uitgevoerd.
Geen originele TNG-afbeeldingen, ZIP, brondata of scanrapporten opgenomen
in de ontwikkelpatch, Git of distributiekandidaat.

## Gerichte wijziging

De structurele controles uit 4a blijven ongewijzigd. De wijziging zit in
PhpBinaryMarker: alleen bij een marker waarvan de volledige beperkte
analyse structurele binaire context bevestigt, worden de volgende
controles toegepast:

- Onveranderde beoordeling van tekst direct achter de openingstag.
- Een onmiddellijke, lexicaal verbonden aanroep of variabele-operatie met
  niet-ASCII identifierbytes blijft geloofwaardig.
- Na een binaire onderbreking worden latere printbare tekstgedeelten
  afzonderlijk bekeken. Een los niet-specifiek variabelfragment of
  slechts het begin van een niet-specifieke aanroep is dan geen
  zelfstandig argument voor hoge prioriteit. Ze worden niet over de
  binaire tussenruimte aan elkaar gekoppeld.
- Samenhangende aanroepvormen, variabele-operaties, bekende PHP-
  constructies, superglobal-invoer, uitvoeringsindicatoren en tekstuele
  commando's behouden conservatieve beoordeling.
- Volledige PHP-tags, markers buiten de begrensde gecomprimeerde regio,
  foutieve containerstructuur, onvolledige analyse en sterke afzonderlijke
  detectieregels blijven beschermd. De complete reguliere analyse blijft
  actief; een lage bevinding is een handmatig controlepunt, niet een
  schoonverklaring.

De structurele heuristiek decodeert geen afbeeldings- of PDF-inhoud.
De decompressie in het bovenstaande praktijkonderzoek is apart, alleen
als lokale diagnostiek uitgevoerd. Geen nieuwe softwareafhankelijkheden.

Nieuwe detectierevisie: binary-context-4b. Een onafgeronde scan van een
eerdere detectierevisie mag niet met de nieuwe regels worden gemengd.
Start daarvoor een nieuwe scan. Afgeronde historische rapporten blijven
leesbaar; oude rapporten worden niet opnieuw geclassificeerd.

De private kandidaatversie is 0.1.0-dev.4b. De bronlock is opnieuw
vastgelegd voor 36 bronnen (twee gewijzigde PHP-bronnen), zonder
wijziging van de standaardpolicy of bestaande releasevoorwaarden.

## Installatie

Stop de bestaande server met Ctrl+C. Pak deze ontwikkelpatch uit in de
hoofdmap van de ontwikkelrepository waarin bestand 4a geïnstalleerd is.
Bestand 4b hoeft niet vooraf geïnstalleerd te zijn.
De twee handmatig gecorrigeerde regels in TNGBatchRiskRegression.php
blijven behouden: dat bestand wordt niet door deze patch vervangen.
De eerdere tijdelijke kandidaten worden niet overschreven.

Gewijzigd:
- app/Core/Detection/PhpBinaryMarker.php
- app/Modules/TNG/BatchTNGRiskScanner.php
- distribution/tng/release-sources.json
- bin/tng-release-builder.js

Nieuw:
- tests/TNGBinaryMarkerContextRegression.php (veilige herziene versie)
- tests/TNGDistributionHygieneRegression.js
- docs/TNG_BINARY_MARKER_CONTEXT_0003e_4b.md

## Regressie en lokale praktijkcontrole

Vanuit de ontwikkelprojectmap, Windows PowerShell:

```powershell
php -d memory_limit=128M tests/TNGBinaryMarkerContextRegression.php
php -d memory_limit=128M tests/TNGBinaryPrecisionRegression.php
php -d memory_limit=128M tests/TNGPrecisionCalibrationRegression.php
php -d memory_limit=128M tests/TNGBatchRiskRegression.php
node --test tests/TNGReleaseBuilderRegression.js tests/TNGDistributionHygieneRegression.js
node bin/tng-release-builder.js check
```

De nieuwe suite bevat 29 synthetische tests, waarvan één de bescherming
tegen hervatten van een oude 4a-scan controleert. De oudere suites
blijven ongewijzigd: 37, 35 en 29 tests. Controleer eventuele SKIP-redenen;
bij fouten eerst corrigeren. Node-builder: 19 bestaande tests en 3 nieuwe distributietests (22 totaal).

Dezelfde nieuwe suite kan optioneel drie aanvullende lokale praktijktests
uitvoeren door het TNG-hoofdpad mee te geven:

```powershell
php -d memory_limit=128M tests/TNGBinaryMarkerContextRegression.php "E:\back_HKL_Public_2026-07-07\historischekringlosser.nl\public_html\genealogie"
```

Gecombineerd verwacht: 32 tests. De drie praktijkgevallen gebruiken
uitsluitend de drie genoemde pictogram-paden onder img/public van
het opgegeven lokale pad. De bestandsidentiteiten zijn uitsluitend in
het testprogramma vastgelegd; geen allowlist in de detector, geen
bestandsnaamafhankelijke scoreverlaging en geen bestand uit het
distributiepakket. Een afwijkend bestand wordt als SKIP aangemerkt;
onderzoek dan het afwijkende lokale bestand apart. De test schrijft
niets naar de TNG-kopie.

## Kandidaat en eindscan

Na geslaagde regressies en broncontrole:

```powershell
$candidate = (node bin/tng-release-builder.js build --path-only)
if ($LASTEXITCODE -ne 0) { throw 'Bouwen mislukt.' }
$candidate
node bin/tng-release-builder.js verify "$candidate"
if ($LASTEXITCODE -ne 0) { throw 'Integriteitscontrole mislukt.' }
& (Join-Path $candidate 'start-tng.cmd') -CheckOnly
```

Verwacht: 36 bronbestanden, 21 classes, 42 kandidaatbestanden, versie
0.1.0-dev.4b, openbare verspreiding geblokkeerd. Start de nieuwe
kandidaat na geslaagde preflight en start een NIEUWE scan van dezelfde
lokale stabiele TNG-back-up met standaardprofiel en historische
incidentopties uit. Vergelijk met 4a én 4. We voorspellen geen nieuwe
totaaltelling: andere bestanden kunnen nog nader onderzoek vereisen.

## Beschikbare validatie in ontwikkelomgeving

De PCRE2-expressies uit de gewijzigde contextmethoden zijn gecompileerd
en met een afzonderlijke byte-contextcontrole onderzocht. Alle twaalf
openingsbyteparen in de drie lokale pictogrammen voldoen daar aan de
nieuwe zwakke context. Tien aanvullende synthetische bytecontroles zijn
geslaagd, waaronder betekenisvolle code die geloofwaardig moet blijven.
Dit is geen runtime-uitvoering van de PHP-engine. De PHP-suites en
volledige praktijkscan moeten nog op de Windows-werkcomputer draaien.

De bestaande Node-builder regressie (19/19) en aanvullende distributieproeven
(3/3) zijn geslaagd, 22/22 totaal. De broncontrole en bouw- en
integriteitscontrole zijn geslaagd op de samengestelde gecontroleerde
bronnen. De vier runtime- en builderbestanden zijn ongewijzigd ten
opzichte van 4b. Geen echte PHP-
runtime of Windows PowerShell in deze ontwikkelomgeving. Geen openbare
release en geen Git-commit. Licentie/distributietoestemming blijft
geblokkeerd tot de besluitvorming in bestand 5.
