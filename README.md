# HKL Website Forensics Suite

Modulaire, alleen-lezen forensicssoftware van de Historische Kring Losser.
De suite onderzoekt lokale, geautoriseerde kopieën van websites op
technische risico-indicatoren. Zij verandert geen bestanden van de scanbron
en verwijdert of isoleert niets automatisch.

Ontwikkelmijlpaal: **Commit 0003e – TNG Scanner Distribution**.
Gecombineerde Windows-eindvalidatie geslaagd: 89/89 syntaxcontroles,
720/729 regressies, 9 verklaarde OS-afhankelijke skips, 0 mislukt.
De schone kandidaat en Windows-preflight zijn bevestigd. De lokale
Git-cycle staat nog open. De zelfstandige kandidaat is
**0.1.0-dev.4e.1**, uitsluitend voor intern testen.

## Ondersteunde platforms

| Platform | Huidige functionaliteit |
|---|---|
| MediaWiki | Platform- en mapherkenning, batchinventarisatie met SHA-256, statische risicodetectie, voortgang en rapportage. |
| TNG (The Next Generation of Genealogy Sitebuilding) | Platform- en versieherkenning, mapprofielen, padinventarisatie, metadata- en PHP-risicoanalyse, begrensde bestandsprobes, batchverwerking met hervatten en rapportage. |

WordPress, Piwigo en Laravel zijn mogelijke toekomstige modules; ze zijn
nog niet in deze suite geïntegreerd. Het HKL-mapprofiel is optioneel en
historische HKL-incidentindicatoren zijn afzonderlijk instelbaar bij TNG.

## Installatie

Vereisten: PHP 8.1 of hoger en Composer; getest door de beheerder op de
lokale Windows-omgeving met PHP 8.4. Node.js (20 of hoger aanbevolen)
is nodig voor de JavaScript-regressies, gezamenlijke eindvalidatie,
clean builder en optionele binaire vervolgcontrole. Voor de normale
basisscan van een gebouwde kandidaat is Node.js niet nodig.

Open in PowerShell of de VS Code-terminal de hoofdmap van het project:

```powershell
composer install
php -d memory_limit=128M -S 127.0.0.1:8080 -t public
```

Open daarna <http://127.0.0.1:8080> en kies MediaWiki of TNG.
Gebruik uitsluitend de lokale loopback-server; publiceer de scanner nooit
op een publieke webserver.

## Scannen

1. Maak een stabiele lokale kopie van de gewenste website.
2. Selecteer de juiste platformmodule.
3. Geef de hoofdmap van de installatie op, niet de bovenliggende
   hostingmap. Kies bij TNG het standaardprofiel of het toepasselijke HKL-profiel.
4. Start de scan. Laat bronbestanden tijdens de scan ongewijzigd.
5. Beoordeel eerst de kritieke en hoge meldingen en controleer de
   analysedekking. Gebruik zo mogelijk betrouwbare referentiebestanden
   van exact dezelfde softwareversie en dezelfde uitbreidingen.
6. In TNG kan een afgerond rapport opnieuw worden geopend met het scan-ID.
   Pauzeren en hervatten werkt na een bevestigde batch; een niet-afgeronde
   inventarisatie vereist een nieuwe scan. MediaWiki heeft deze
   hervatfunctie nog niet.

## Commandoregel

TNG kan ook zonder browser worden gescand:

```powershell
php -d memory_limit=128M bin/tng-risk-scan.php start "D:\Back-up\genealogie"
php -d memory_limit=128M bin/tng-risk-scan.php status "SCAN-ID"
php -d memory_limit=128M bin/tng-risk-scan.php resume "SCAN-ID"
```

Vervang de voorbeeldwaarden door jouw lokale pad en scan-ID.
Gebruik indien van toepassing expliciet `--hkl` bij start; de
onafhankelijke optie `--hkl-iocs` is bedoeld voor HKL-incidentonderzoek.
Beide zijn standaard uitgeschakeld in de CLI.

Reeds opgeslagen scans vergelijken:

```powershell
php -d memory_limit=128M bin/scan-performance.php list
php -d memory_limit=128M bin/scan-performance.php compare "OUD-SCAN-ID" "NIEUW-SCAN-ID"
```

Vergelijk alleen dezelfde platforms, bronkopie en instellingen. TNG heeft
nog geen volledige bronbestand-hashes; een gelijke TNG-padinventaris
bewijst geen gelijke bestandsinhoud.

## Testen

```powershell
node bin/validate-release.js
```

Op Windows met Laravel Herd is `php` soms een `php.bat`-wrapper.
Stel dan in dezelfde PowerShell-terminal het daadwerkelijke uitvoerbare
PHP-bestand in, vóór het starten van de runner:

```powershell
$env:HKL_PHP_BINARY = (php -r 'echo PHP_BINARY;').Trim()
node bin/validate-release.js
```

Deze instelling geldt alleen voor de huidige terminal en wordt niet
in Git opgeslagen. Bij een gewone PHP-installatie op PATH is zij niet nodig.

Deze centrale controle voert 17 PHP- en 12 JavaScript-testgroepen uit,
controleert de bronlock en bouwt voor de HTTP-test een schone kandidaat.
De HTTP-test gebruikt alleen een eigen loopback-server en synthetische
fixture. Een overgeslagen test wordt afzonderlijk geteld. Na een fout
niet committen. Het geneste standaardprofiel wordt apart gerapporteerd,
niet dubbel geteld. Zie de [eindvalidatie 0003e](docs/FINAL_VALIDATION_0003e.md).

## Zelfstandige TNG-scanner (interne kandidaat)

```powershell
node bin/tng-release-builder.js check
$candidate = node bin/tng-release-builder.js build --path-only
if ($LASTEXITCODE -ne 0) { throw 'Bouwen mislukt.' }
node bin/tng-release-builder.js verify "$candidate"
if ($LASTEXITCODE -ne 0) { throw 'Verificatie mislukt.' }
& (Join-Path $candidate 'start-tng.cmd') -CheckOnly
```

Pas na geslaagde preflight start je dezelfde kandidaat met
`& (Join-Path $candidate 'start-tng.cmd')`. Deze heeft alleen het
standaard TNG-profiel; PHP CLI 8.1+ is nodig, geen Composer of Node.js
voor de basisscan. De optionele aanvullende binaire controle gebruikt
Node.js 20+ en de opdracht `node bin/tng-binary-review.js export`
met de absolute scanmap en lokale TNG-bronmap. Het dashboard koppelt
het detailrapport aan exact dezelfde afgeronde scan.

De kandidaat wordt gebouwd vanuit 40 vastgelegde bronbestanden;
46 exacte uitvoerbestanden inclusief manifest en SHA256SUMS. Voer de
integriteitscontrole vóór het scannen uit; toegevoegde lokale
rapporten maken een gebruikte kandidaat terecht niet pristine.
De kandidaat bevat een tweetalige QUICKSTART. Uitgebreide handleidingen
staan in docs. Geen openbare distributie, tag, release of pakketpublicatie
zolang licentie en toestemming niet zijn vastgesteld.

## Veiligheid en grenzen

- Risicoscores en zekerheidspercentages zijn indicatieve heuristieken,
  geen bewezen malwareclassificatie of statistisch gevalideerde kansen.
- 100% voortgang betekent niet dat de website schoon is. TNG controleert
  grote niet-PHP-bestanden steekproefsgewijs; onvolledige analyses worden
  gemeld. De MediaWiki-module heeft nog beperktere dekkingstellers.
- Geen volledige database-, archief-, shell-, server- of live-incidentanalyse.
- Rapporten staan lokaal in `storage/scans/<scan-id>/`, met onder andere
  `findings.jsonl` en `risk-summary.json`. Deze kunnen gevoelige paden en
  indicatoren bevatten. Commit geen scanresultaten, back-ups, configuratie
  van echte websites of wachtwoorden naar Git.
- De suite is een ontwikkelversie, geen gecertificeerde beveiligingsscanner
  of reeds vrijgegeven distributieversie voor derden.

## Documentatie

- [Changelog](docs/CHANGELOG.md)
- [Roadmap](docs/ROADMAP.md)
- [Precision Detection Engine](docs/PRECISION_DETECTION.md)
- [TNG-module: technische werking](docs/TNG_SCANNER_FOUNDATION.md)
- [TNG-dashboard installeren en gebruiken](docs/TNG_DASHBOARD_INSTALLATIE.md)
- [Prestatievalidatie 6a](docs/PERFORMANCE_VALIDATION_0003d_6a.md)
- [Gedeelde dashboards 6b](docs/UNIFIED_DASHBOARD_0003d_6b.md)
- [Testverslag Commit 0003d](docs/TESTVERSLAG_COMMIT_0003d.md)
- [Eindvalidatie en Git-cycle](docs/FINAL_VALIDATION_0003d.md)

- [Eindvalidatie Commit 0003e](docs/FINAL_VALIDATION_0003e.md)
- [Testverslag Commit 0003e](docs/TESTVERSLAG_COMMIT_0003e.md)
- [Zelfstandige TNG-scanner: handleiding (NL)](docs/TNG_SCANNER_HANDLEIDING_NL.md)
- [Standalone TNG scanner: user guide (EN)](docs/TNG_SCANNER_USER_GUIDE_EN.md)
- [Licentie- en distributiecontrole](docs/TNG_DISTRIBUTION_LICENSE_REVIEW.md)
