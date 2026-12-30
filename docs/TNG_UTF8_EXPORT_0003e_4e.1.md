# Commit 0003e – Bestand 4e.1: UTF-8 Report Export & Validation Diagnostics

## Aanleiding en gevalideerde praktijk

Op 30 december 2026 verwerkte de zelfstandige TNG-scanner 15.0.4,
scan HKL-TNG-20261230-175225-96b5c7f4f9, 9.848 bestanden. De
risicotelling bleef 158 (0 kritiek, 75 hoog, 15 middel, 68 laag).
1.199 PHP-kandidaten afgerond, 1.931 steekproefsgewijze probes,
geen onvolledige of mislukte records. De aanvullende review onderzocht
105/105 geselecteerde binaire bestanden, 0 onvolledig.

De import van een via een Windows PowerShell-tekstpipeline opgeslagen
detailrapport werd geweigerd. De serverreferentie, inventarishash en
oorspronkelijke rapporthash kwamen overeen, maar de rijhash niet.
Een rechtstreeks in Node.js naar UTF-8 geschreven JSON-bestand werd
wel geaccepteerd. Dat wijst op een coderingsprobleem in het eerdere
exporttraject; welke bytes precies verschilden is niet vastgesteld.
De praktijkimport gaf vervolgens deze matrix:

| Controleprioriteit | Kritiek | Hoog | Middel | Laag | Totaal |
| --- | ---: | ---: | ---: | ---: | ---: |
| Prioriteit | 0 | 71 | 0 | 14 | 85 |
| Context | 0 | 4 | 0 | 6 | 10 |
| Regulier | 0 | 0 | 15 | 48 | 63 |
| Totaal | 0 | 75 | 15 | 68 | 158 |

Dit is een verdeling voor handmatige controle, geen wijziging van de
oorspronkelijke ernst of een schoonverklaring.

## Wijzigingen

- Nieuwe opdracht: `node bin/tng-binary-review.js export <scanmap> <bronmap>`.
  Node.js schrijft het volledige, bestaande 4e-detailformaat rechtstreeks
  als UTF-8 zonder BOM naar een uniek `tng-binary-review-*.json` in
  de lokale tijdelijke map (op Windows doorgaans %TEMP%).
  De inhoud passeert geen PowerShell-tekstpipeline. Stdout geeft alleen
  het pad terug. Geen vrij configureerbaar uitvoerbestand, overschrijven
  of export in de scanopslag, TNG-bronmap of scannerinstallatie.
- De grens van 10.000 bevindingen en 8 MiB voor dashboardimport geldt
  ook voor deze export. Bij overschrijding geen ingekort rapport of
  succesmelding. Een mislukte schrijfoperatie wordt opgeruimd voor
  zover mogelijk. Op Unix wordt een bestand met rechten 0600 geopend;
  op Windows gelden de rechten van de lokale tijdelijke map.
- De bestaande `review` en `review --details` blijven beschikbaar.
  Gebruik `export` voor een detailbestand, niet PowerShell Set-Content
  of uitvoeromleiding van JSON. Het rapport bevat relatieve paden,
  mogelijk persoonsgegevens; houd het lokaal en verwijder het na gebruik.
- De gedeelde dashboardcomponent heeft gerichte Nederlandstalige en
  Engelstalige foutmeldingen, met een vaste foutcode. De bestaande
  importcontroles en de koppeling met de originele JSONL-rijen blijven
  intact. Bij een fout worden eerder geladen reviewgegevens gewist.
- Geen aanpassing van PHP, detectie-algoritmen, scoring, binaire
  reviewprioriteiten, API-beveiliging of scanopslag. De detectierevisie
  blijft binary-context-4b. Bestaande geldige 4e-detailrapporten blijven
  bruikbaar; geen nieuwe scan vereist voor een nieuwe export van
  dezelfde afgeronde scan en stabiele lokale bron.
- De normale scanner heeft geen Node.js nodig. Uitsluitend deze
  aanvullende diagnose/export vereist Node.js 20+.

## Foutmeldingen

| Code | Actie |
| --- | --- |
| file-read, file-limit | Selecteer het juiste lokale JSON-bestand; groter dan 8 MiB wordt geweigerd. |
| utf8, json | Exporteer opnieuw met export; bewerk het rapport niet. |
| detail-required | Gebruik het detailrapport, niet de samenvatting van review. |
| wrong-scan | Open exact dezelfde afgeronde scan en controleer de detectieversie. |
| reference-unavailable | Controleer de lokale server, juiste afgeronde scan en editie. |
| reference-mismatch | Exporteer vanuit de originele scanopslag. |
| row-limit, row-count, row-layout | Controleer het volledige rapport; maximaal 10.000 bevindingen. |
| review-evidence, counts, coverage | Genereer een consistent rapport opnieuw. |
| row-hash | Rijprojectie wijkt af; export opnieuw zonder tekstpipeline. |
| crypto | Open via de lokale starter (127.0.0.1); SHA-256 moet beschikbaar zijn. |
| invalid-report | Exporteer opnieuw, rapporteer de foutcode indien het probleem blijft. |

Er worden geen ruwe foutmeldingen, padnamen of hashes in de
foutdiagnostiek getoond. De server ontvangt bij import nog altijd
alleen de scan-ID. De koppeling is geen bewijs van de juistheid van
de reviewadviezen of historische bronbytes.

## Installatie en validatie

Stop de scanner, pak de patch uit in
D:\Development\HKL-Website-Forensics-Suite, bevestig vervangen.
Dit is een vervolgpatch op 4e. Installeer niet in de TNG-bronmap of
een oude tijdelijke kandidaat.

```powershell
node --test tests/TNGBinaryVerificationRegression.js tests/TNGBinaryReviewRegression.js tests/TNGBinaryDashboardIntegrationRegression.js tests/TNGReleaseBuilderRegression.js tests/TNGDistributionHygieneRegression.js tests/TNGStandaloneBrowserRegression.js tests/TNGDashboardBrowserRegression.js
node bin/tng-release-builder.js check
```

Ontwikkelfixture: Node.js 24.24.0, 149/149 tests geslaagd; 11 nieuwe
tests, onder andere directe UTF-8-export (diakritische tekens, niet-
Latijnse letters, emoji en decomposed Unicode), onafhankelijke
rijhash, ongewijzigde originele scanbestanden, twee unieke exports,
grenzen, standaardpolicy, een werkelijk gebouwde clean kandidaat,
verkeerde rijhash en foutcodes. Op Windows kunnen bestaande
symlinktests overgeslagen worden indien links niet beschikbaar zijn.
PHP is in de ontwikkelomgeving niet geïnstalleerd; geen PHP-tests
opnieuw uitgevoerd. PHP-detectiebronnen zijn byte-identiek aan 4e. Alleen de cacheversie
van het gedeelde script in public/tng.php is aangepast.

## Directe export voor bestaande 4e-praktijkscan

Vanuit de ontwikkelrepository, met de variabele $candidate nog
verwijzend naar de oude 4e-kandidaat (niet een nieuwe kandidaat):

```powershell
$scan = Join-Path $candidate 'storage\scans\HKL-TNG-20261230-175225-96b5c7f4f9'
$source = 'E:\back_HKL_Public_2026-07-07\historischekringlosser.nl\public_html\genealogie'
Test-Path -LiteralPath $scan
```

Alleen als True: gebruik de nieuwe ontwikkel-CLI. De volgende opdracht
schrijft zelf naar de tijdelijke map en geeft alleen het bestandspad.

```powershell
$review = node bin/tng-binary-review.js export "$scan" "$source"
if ($LASTEXITCODE -eq 0) { $review }
```

Kies het nieuwe bestand in de bestaande 4e-browserinterface, bij
dezelfde afgeronde scan. Om het bestand in Verkenner te vinden, typ
%TEMP% in de adresbalk of open de map met `explorer.exe $env:TEMP`.
De scanner moet tijdens het importeren bereikbaar zijn. Een bestaande
4e-dashboardversie kan een geldig nieuw rapport inlezen; de nieuwe
specifieke foutmeldingen zijn beschikbaar vanaf 4e.1.

## Nieuwe schone kandidaat 4e.1

```powershell
$candidate = node bin/tng-release-builder.js build --path-only
$candidate
node bin/tng-release-builder.js verify "$candidate"
& (Join-Path $candidate 'start-tng.cmd') -CheckOnly
& (Join-Path $candidate 'start-tng.cmd')
```

Verwacht 40 gecontroleerde bronbestanden, 21 PHP-classes,
46 kandidaatbestanden (44 payload), versie 0.1.0-dev.4e.1.
Er zijn geen Composer-afhankelijkheden of distributiebestanden
bijgekomen. Alleen de checksums van drie gewijzigde vastgelegde
bronnen zijn vernieuwd; de nieuwe bronlock is vast gepind.

Na een nieuwe praktijkscan (zelfde lokale stabiele TNG-kopie en
standaardbeleid) noteer je het scan-ID en gebruik je:

```powershell
$scan = Get-ChildItem -LiteralPath (Join-Path $candidate 'storage\scans') -Directory |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
$scan.Name
```

Controleer dat dit de afgeronde scan is. Stop de lokale server en
exporteer rechtstreeks met de CLI van de nieuwe kandidaat.

```powershell
$review = node (Join-Path $candidate 'bin\tng-binary-review.js') export "$($scan.FullName)" "$source"
if ($LASTEXITCODE -eq 0) { $review }
```

Start opnieuw, open diezelfde scan-ID, laad het bestand bij
Aanvullende binaire controle. Controleer matrix, filter, paginering
en originele risicotelling. Optioneel selecteer een detailrapport
van een andere scan: er moet [wrong-scan] staan, zonder oude review.
Genereer niet een nieuwe scan voor het oude rapport.

Openbare distributie blijft geblokkeerd zolang licentie/toestemming
niet bevestigd is. Geen Git-commit tot de praktijkcontrole en
eindvalidatie. Dit is geen malwarevrijverklaring.
