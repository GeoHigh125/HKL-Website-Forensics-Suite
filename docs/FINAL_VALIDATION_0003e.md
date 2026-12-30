# Commit 0003e — Bestand 5: Final Distribution Validation, Documentation & Git-cycle

Datum: 30 december 2026

Referentiecommit 0003d: 9bb509b8ee0325cd67cd957052d7913d477836a4

**Status:** Windows-eindvalidatie na Bestand 5a geslaagd met negen
verklaarde OS-afhankelijke skips; 89/89 syntaxcontroles, 720/729
regressies geslaagd, 0 mislukt. Schone kandidaat en Windows-preflight
bevestigd door de beheerder. Git-inhoud, staging en lokale commit staan
nog open. Openbare vrijgave blijft geblokkeerd.

## 1. Opzet en installatie

Deze vervolgpatch sluit de ontwikkelmijlpaal 0003e af. Installeer alle
eerdere bestanden 1 t/m 4e.1 en pak deze patch uit in de lokale hoofdmap van
HKL-Website-Forensics-Suite, naast de overige ontwikkelbestanden. Bevestig
vervangen. Stop eventuele scanners bij het bijwerken. Werk niet in een
TNG-bronmap, websitewebroot of oude tijdelijke standalone kandidaat.

Er is geen wijziging aan de 40 gelockte distributiebronnen, detectie,
interfaces, scoremodel, bronlock, versie of builder van 4e.1. De kandidaat
blijft byte-identiek met dezelfde 46 bestanden (44 payload), inclusief
manifest en SHA256SUMS. De uitgebreide handleidingen zijn ontwikkel-
documentatie; de reeds gebundelde tweetalige QUICKSTART blijft ongewijzigd.

De oude distributieplanning in profile.json blijft historisch: de
check uit bestand 1 vergelijkt met 0003d en hoort gewijzigde bronnen te
signaleren. Gebruik nu de gecontroleerde release-lock en de clean builder.

De patch actualiseert de centrale validator, statische isolatie-regressie
(5 routes, inclusief reviewreferentie), standaardpolicy-fixture (nu ook
PhpBinaryMarker) en HTTP-regressie. De HTTP-test bouwt nu met de echte
clean builder en valideert vóór gebruik, gebruikt gegenereerde autoloading,
lokale standaardpolicy, een unicode-bestandsnaam in een inert synthetisch
TNG-bestand, directe UTF-8-reviewexport en de daadwerkelijke PHP-API-
referentie. Tests schrijven uitsluitend in een eigen tijdelijke map
en verbinden met hun eigen loopback-server; geen echte website of
bestaande rapporten. Er is een nieuwe regressiegroep voor tellingen,
testdekking en de read-only Git-scopecontrole.

## 2. Volledige gecombineerde eindvalidatie (Windows PowerShell)

Open PowerShell in de ontwikkelrepository. Controleer PHP (CLI 8.1+),
Node.js 20+ en Git. Bij Herd kiest Node niet rechtstreeks een php.bat:
gebruik de echte executable.

```powershell
php -v
node -v
git --version
$env:HKL_PHP_BINARY = (php -r 'echo PHP_BINARY;').Trim()
Test-Path -LiteralPath $env:HKL_PHP_BINARY
node bin/validate-release.js
$LASTEXITCODE
```

Verwacht bij een complete uitvoering 89 syntaxiscontroles (60 PHP,
29 JavaScript), 17 PHP- en 12 JavaScript-regressiegroepen. De runner
start de groepen zonder websitepad en begrenst PHP tot 128 MiB.
De 13 onderliggende standaardfixturetests zijn onderdeel van de
5 overkoepelende policytests; de kindtellingen worden daarnaast getoond
maar niet dubbel opgeteld. De vernieuwde clean HTTP-test bevat 10 cases.
JavaScript TODO's of annuleringen zijn geen succes.

- Exit 0: technische regressiegate geslaagd; eventuele SKIP-redenen
  apart beoordelen. Controleer ook de eindresultaatregels.
- Exit 1: syntaxis- of testfout, ontbrekende geldige testtellingen;
  niet committen voordat onderzocht en hersteld.
- Exit 2: ongeldige invoer, ontbrekende bestanden, bronlockprobleem of
  runtimeprobleem; niet omzeilen.

Op Windows kunnen linktests omdat symlinkondersteuning ontbreekt worden
overgeslagen. Controleer elke feitelijke SKIP-regel. Onverwachte skips,
mislukte of geannuleerde tests, een ontbrekend resultaat of een niet
onderzochte runtimeblokkade mogen niet als geslaagd worden afgetekend.
Als de runner stopt, stuur alleen de eindresultaten, relevante foutregels
en SKIP-redenen; geen persoonsgegevens, wachtwoorden of ruwe rapporten.

De beheerder voerde Bestand 5 op Windows uit: 89/89 syntax,
715/728 regressies geslaagd, 9 OS-afhankelijke skips, 4 mislukt.
Alle 17 PHP-groepen waren in orde (521/527 geslaagd, 6 skips;
de inbegrepen standaardfixture 13/13). De 4 fouten zaten uitsluitend
in de Git-fixtures: Git en Node herkenden de tijdelijke Windows-
werkmap niet als dezelfde hoofdmap. Bestand 5a gebruikt nu Git's
eigen root/prefixcontrole en native realpath. Een extra regressie
bevestigt dat een submap nog steeds wordt geweigerd. Geen wijzigingen
aan de scanner, bronlock, toelatingslijst of risicobeoordeling.
De Windows-hertest is vervolgens daadwerkelijk geslaagd: 89/89
syntaxcontroles, 720/729 regressies (PHP 521/527, JS 199/202),
9 skips, 0 mislukt en 0 testgroepen met fout of ontbrekend resultaat.
De finale Git-fixturetestgroep slaagde met 11/11. De eerdere negen
SKIP-redenen zijn beoordeeld: acht linktests waarvoor symbolische links
niet beschikbaar zijn (vijf PHP, drie JS) en één Unix-specifieke
PHP-padtest. Deze tests zijn niet uitgevoerd en blijven openstaande
platformdekking; zij blokkeren deze interne ontwikkelcyclus niet.

Er is hier geen PHP-runtime beschikbaar; de gecombineerde runner is
daarom niet in de voorbereidingsomgeving met echte PHP uitgevoerd. In de samengestelde fixture zijn
29/29 JS-syntaxcontroles en alle 202 JS-tests daadwerkelijk uitgevoerd,
waaronder tijdelijke Git-fixtures en de schone builder. De PHP-suites zijn inmiddels op de Windows-ontwikkelcomputer
bevestigd; de opstartcontrole is eveneens geslaagd (zie § 3).

## 3. Schone kandidaat en praktijkcontrole

```powershell
node bin/tng-release-builder.js check
if ($LASTEXITCODE -ne 0) { throw 'Broncontrole mislukt.' }
$candidate = node bin/tng-release-builder.js build --path-only
if ($LASTEXITCODE -ne 0) { throw 'Bouwen mislukt.' }
$candidate
node bin/tng-release-builder.js verify "$candidate"
if ($LASTEXITCODE -ne 0) { throw 'Verificatie mislukt.' }
& (Join-Path $candidate 'start-tng.cmd') -CheckOnly
```

Verwacht 40 gecontroleerde bronnen, 21 PHP-classes, 46 bestanden
(44 payload), 0.1.0-dev.4e.1; openbare verspreiding geblokkeerd.
Geen tests, bestaande vendor, Git, interne profielen of eerder opgeslagen
scanresultaten in kandidaat. De gegenereerde autoloader is noodzakelijk;
de kandidaat heeft geen externe Composer-pakketten.

Een onafhankelijke lokale praktijkcontrole is in 4e.1 al uitgevoerd:
een verkeerde scan-ID werd met [wrong-scan] geweigerd. Na een directe
UTF-8-export bij de juist geopende scan werd het rapport geaccepteerd:
105/105 geselecteerde binaire bestanden, 0 onvolledig, 158 oorspronkelijke
bevindingen, 85 prioriteit / 10 context / 63 regulier. Bewaar dit resultaat
als praktijkbewijs. De runtimebronlock is in bestand 5 niet gewijzigd.
Een nieuwe volledige praktijkscan is daarom niet nodig voor dit
documentatie- en validatieonderdeel als de bronlock en gecombineerde
eindvalidatie slagen. Eventueel herhalen met dezelfde stabiele eigen
bron en standaardinstellingen. De beheerder heeft de schone kandidaat vervolgens gebouwd en vóór
gebruik geverifieerd: 40 bronnen, 21 lokale PHP-classes, geen externe
Composer-pakketten, 46 exacte bestanden (44 payload), versie
0.1.0-dev.4e.1. De Windows-starter meldde PHP 8.4.27, Standard TNG
policy OK en Preflight OK; er werd geen server gestart. De kandidaat
is dus technisch gevalideerd voor intern gebruik. De werkelijke
repositorycontrole en Git-cycle moeten nog plaatsvinden.

Verifieer altijd vóór de eerste scan. Een gebruikte kandidaat met
lokale rapporten is terecht niet meer pristine. Oude kandidaten hebben
aparte opslag. Nieuwe builds maken geen kopie van oude scans. Gebruik
de juiste scan-ID en kandidaat (zie de NL/EN handleidingen).

## 4. Git — read-only pre-stage-controle

Geen Git-mutaties vanuit de validator of bestandscontrole. De scopecheck
werkt voor deze ontwikkelcyclus op exact de vastgelegde baseline, niet
na een nieuwe commit. De staginglijst omvat alle 78 toegestane paden
van 0003e, inclusief deze lijst zelf; het aantal daadwerkelijke
gewijzigde bestanden kan lager zijn indien een bestand al bytegelijk
is aan de baseline.

```powershell
git status --untracked-files=all
git log -1 --oneline
git diff --stat
git check-ignore storage/scans/__hkl_test__/inventory.jsonl
git ls-files -- storage
node bin/check-0003e-git.js pre-stage
```

Verwacht HEAD 9bb509b en geen onverwachte changes/staged items. De
voorbeeldinventaris hoort genegeerd te worden. De beheerder bevestigde
dat de vijf gevolgde placeholders in de baseline onder cache, logs,
reports, scans en temp staan. De eerdere checker gebruikte abusievelijk
tmp in plaats van temp en weigerde daarom de echte repository.
Bestand 5b corrigeert uitsluitend het exacte pad storage/temp/.gitkeep
en breidt de bestaande Git-fixtures uit; alle andere opslagbestanden
blijven buiten de toelatingslijst. Herhaal eerst de gerichte test:

```powershell
node --test tests/TNGFinalValidationRegression.js
node bin/check-0003e-git.js pre-stage
```

Controleer ook dat
rapporten, exports, genealogische gegevens, websitekopieën, dumps,
wachtwoorden, lokale configuratie, antivirusquarantaine en ZIP's
niet in de wijzigingen terechtkomen. De tool leest Git-status en
paden, geen geheime inhoud of remote repositoryinstellingen; hij is
geen privacy-audit of autorisatiemiddel. Git-ignore maakt geen eerder
gecommitteerde gegevens ongedaan. Controleer de geschiedenis apart
als er twijfel bestaat. Voer geen history rewrite of force push uit.

Bij afwijkingen: stop en beoordeel de meldingen; niet de vaste lijst
of bronlock aanpassen om een fout te omzeilen.

## 5. Stage uitsluitend de bedoelde bestanden

Pas na het slagen van de tests en pre-stage scopecheck:

```powershell
$paths = Get-Content docs/COMMIT_0003e_FILES.txt
git add -- $paths
git status
git diff --cached --stat
git diff --cached --check
node bin/check-0003e-git.js staged
```

De checker verifieert de vaste lijst, baseline, status, reguliere
staged Git-files en opslaguitsluiting. Hij voorkomt geen bewust
gemanipuleerde Git/tooling, speciale indexflags of geheimen binnen een
toegestaan projectbestand. Bekijk de staged diff zelf waar nodig:
`git diff --cached`. Gebruik geen `git add .` of brede wildcards.
Bij een whitespaceprobleem in een vastgelegde bron niet zomaar
opschonen: dat verandert de bronhash; bespreek eerst de afwijking.
Onverwachte staged bestanden of unstaged aanvullingen blokkeren de
check. Deel alleen namen en totalen, niet ruwe private inhoud.

## 6. Lokale commit; push alleen na bevestigde private bestemming

Pas nadat het volledige eindresultaat en de staged controle zijn
beoordeeld:

```powershell
git commit -m "Commit 0003e - TNG Scanner Distribution"
git status
git log -1 --oneline
```

Dit is een lokale ontwikkelcommit, geen openbare releasebeslissing.
Controleer in GitHub of origin de bedoelde **private** repository is en
of de interne bronopslag en de toegangsrechten door HKL zijn toegestaan.
Pas na die afzonderlijke bevestiging:

```powershell
git push
git status
git log -1 --oneline
```

Bij twijfel over repositoryzichtbaarheid of rechten: niet pushen;
behoud de lokale commit. Geen force push, publieke release/tag, of
verspreiding aan derden. Zie TNG_DISTRIBUTION_LICENSE_REVIEW.md voor de
openstaande besluiten. Deel de feitelijke commit-ID en schone status
als bevestiging. De roadmap markeert commit/push niet vooraf als gereed.

Dit sluit de interne ontwikkelmijlpaal af, geen malwarevrijverklaring
van TNG of toestemming voor publicatie.
