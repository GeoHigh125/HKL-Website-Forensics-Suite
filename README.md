# HKL Website Forensics Suite

Modulaire, alleen-lezen forensicssoftware van de Historische Kring Losser.
De suite onderzoekt lokale, geautoriseerde kopieën van websites op
technische risico-indicatoren. Zij verandert geen bestanden van de scanbron
en verwijdert of isoleert niets automatisch.

Ontwikkelmijlpaal: **Commit 0003d – TNG Scanner Foundation**.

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
is alleen nodig voor de JavaScript-regressies en de gezamenlijke eindvalidatie.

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

Deze centrale controle voert de PHP- en JavaScript-syntaxcontroles en de
bestaande regressies uit met testfixtures, zonder echte website te scannen.
Een overgeslagen test wordt afzonderlijk geteld. Na een fout niet committen.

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
