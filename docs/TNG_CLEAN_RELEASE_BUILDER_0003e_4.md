# Commit 0003e – Bestand 4: Clean Release Builder

## Status

Interne, voorlopige testkandidaat `0.1.0-dev.4`, uitsluitend bedoeld voor
HKL-ontwikkeling en lokale validatie. Er is nog geen publicatiebesluit,
bevestigde distributietoestemming of definitief LICENSE-bestand. De builder
heeft geen release- of publicatiemodus. Deze stap levert geen distributie-ZIP
voor TNG-eindgebruikers op.

## Installatie

Pak de ontwikkelpatch uit in de bestaande HKL Website Forensics Suite,
met behoud van de mappen. Bestand 1–3 van 0003e moeten al geïnstalleerd zijn.
Er worden vier nieuwe bestanden toegevoegd; bestaande bronbestanden hoeven
niet te worden overschreven. Er is geen wijziging aan MediaWiki of TNG-detectie.

- `bin/tng-release-builder.js`
- `distribution/tng/release-sources.json`
- `tests/TNGReleaseBuilderRegression.js`
- `docs/TNG_CLEAN_RELEASE_BUILDER_0003e_4.md`

## Ontwikkelvalidatie (Windows PowerShell)

Voer vanuit de hoofdmap van het ontwikkelproject uit. Node.js is alleen nodig
voor het bouwen van de kandidaat en de regressietests.

```powershell
node --test tests/TNGReleaseBuilderRegression.js
node bin/tng-release-builder.js check
```

Verwacht: 19 tests (een linktest kan bij ontbrekende Windows-rechten worden
overgeslagen), 36 vastgelegde bronbestanden, 21 lokale classes en de blokkade
voor openbare verspreiding. Bij een afwijkende bronhash: stop en noteer het
genoemde pad; geen lock wijzigen of hash opnieuw goedkeuren.

```powershell
$candidate = (node bin/tng-release-builder.js build --path-only)
if ($LASTEXITCODE -ne 0) { throw 'Bouwen mislukt.' }
$candidate
node bin/tng-release-builder.js verify "$candidate"
```

De builder maakt een nieuwe willekeurige map `hkl-tng-candidate-...` in de
systeemtijdelijke map, buiten de ontwikkelrepository. Bestaande kandidaten
blijven staan. De verificatie verwacht 42 bestanden: 40 payloadbestanden en
twee integriteitsbestanden. Het pad wordt door Node gekozen, gebruik dus
het werkelijk gerapporteerde pad, niet het pad van de vorige preview.

## Voorbereidende standalonetest

Verifieer eerst de schone kandidaat. Voer daarna uit:

```powershell
& (Join-Path $candidate 'start-tng.cmd') -CheckOnly
```

Verwacht: PHP 8.1+ en Standard TNG policy OK; Preflight OK. No server started.
Als dit lukt, kan de scanner worden gestart met:

```powershell
& (Join-Path $candidate 'start-tng.cmd')
```

De standalone starter luistert op localhost (standaardpoort 8081). Gebruik
een stabiele lokale kopie van TNG; geen actieve website. In de releasekandidaat
zijn alleen standaardinstellingen beschikbaar. Composer en Node.js zijn
niet vereist voor het gebruik van de scanner. PHP moet wel geïnstalleerd zijn.
De rapporten blijven binnen de tijdelijke kandidaatmap. Bewaar belangrijke
rapporten lokaal op een passende beveiligde locatie. Na een scan is de map
niet meer leeg/pristine en zal het integriteitscommando terecht weigeren;
voor een nieuwe installatietest bouw je een nieuwe kandidaat.

## Bouwmechanisme en afbakening

- Preflight controleert het vastgelegde bronprofiel met een ingebouwde
  SHA-256-hash. Daarbij is de basis commit
  `9bb509b8ee0325cd67cd957052d7913d477836a4` plus de geselecteerde wijzigingen
  uit 0003e-2 en 0003e-3. De bronlock accepteert LF of CRLF als dezelfde
  tekst, zonder BOM of andere conversies.
- Bestanden worden alleen uit de expliciete selectie gelezen (maximaal
  1 MiB per bestand, 8 MiB totaal). Geen recursieve kopie van het project,
  geen Git-geschiedenis, lokale configuratie, rapporten, logs, database,
  websitebackup, tests, interne HKL-profielcode of bestaande vendor-map.
- De standaardpolicy komt uit de vastgelegde distributievariant.
  In gedeelde broncode kunnen verwijzingen naar de interne klasse staan;
  de klasse zelf en de interne data zijn niet meegeleverd.
- `composer.json` en `composer.lock` zijn vastgelegd als bewijs van de
  afwezigheid van externe pakketten en worden niet gekopieerd. In het
  pakket ontstaat een expliciete autoloader voor 21 lokale classes; het
  uitvoerbare workerscript wordt niet als class geregistreerd.
- `manifest.json` registreert per payloadbestand het relatieve pad,
  de bytegrootte en SHA-256. `SHA256SUMS.txt` bevat ook de manifesthash,
  maar niet zijn eigen hash. Geen tijdstempel of absoluut bronpad in de
  output. Herhaalde bouwwerken uit dezelfde bron leveren dezelfde bytes.
- De verificatie vergelijkt niet alleen tegen het meegeleverde manifest,
  maar reconstrueert de verwachte bestanden en hashes uit de vastgelegde
  bronlock en vaste gegenereerde inhoud. Extra of ontbrekende bestanden,
  extra mappen, gewijzigde bytes, links en hardlinks worden geweigerd.
- De builder schrijft uitsluitend naar een verse tijdelijke map; bij een
  bouwfout wordt alleen die nieuw gemaakte map opgeruimd. Geen Git-writes,
  geen netwerk, geen uitvoer van gescande code. De builder is bedoeld voor
  een stabiele, vertrouwde lokale ontwikkelcheckout, niet als
  beveiligingsgrens tegen een gelijktijdige lokale aanvaller.
- Hashes geven integriteit tegen de vastgelegde referentie, geen digitale
  handtekening of bewijs van afwezigheid van malware of privégegevens.

## Testverslag en volgende stap

In de ontwikkelomgeving is de Node-regressiesuite uitgevoerd met de
samengestelde, gecontroleerde bronselectie (niet de Windows-checkout van
de gebruiker). De schone kandidaat is gebouwd en geverifieerd. De
Windows/PHP-starttest wordt op de lokale werkcomputer uitgevoerd; PHP en
PowerShell zijn hier niet beschikbaar.

Pas na succesvolle lokale validatie gaan we naar bestand 5:
gecombineerde regressie, licentie en distributietoestemming,
releasevoorwaarden, gecontroleerd archiefproces, documentatie en Git-cycle.
Een openbare release blijft tot die tijd geblokkeerd.
