# Commit 0003d – Bestand 7: Final Validation, Documentation & Git-cycle

## Inhoud van dit pakket

Dit is een aanvullende ZIP voor bestanden 1 t/m 6b. Er wordt geen
productiecode van de scanner vervangen. De bestaande README, changelog en
roadmap zijn gebaseerd op commit 3c9bdce en bijgewerkt; behoud eventuele
eigen wijzigingen bij het uitpakken.

- `README.md`, `docs/CHANGELOG.md` en `docs/ROADMAP.md`: bijgewerkt.
- `docs/TNG_SCANNER_FOUNDATION.md`: technisch overzicht.
- `docs/TESTVERSLAG_COMMIT_0003d.md`: bevestigde praktijkresultaten,
  nog openstaande gezamenlijke eindvalidatie en beperkingen.
- `docs/FINAL_VALIDATION_0003d.md`: deze eindprocedure.
- `docs/COMMIT_0003d_FILES.txt`: exacte lijst van projectbestanden uit
  de updatepakketten 0003d 1 t/m 7.
- `bin/validate-release.js`: read-only testaansturing; tijdelijke
  testfixtures worden door de bestaande tests aangemaakt en verwijderd.

De applicatieversie in config/app.php wordt niet gewijzigd. Commit 0003d
is een ontwikkelmijlpaal, niet een nieuwe formele distributierelease.

## Stap 1 – Installeren

Stop de PHP-developmentserver (Ctrl+C). Pak de ZIP direct uit in
`D:\Development\HKL-Website-Forensics-Suite`, niet in een extra map.
Er is geen nieuwe Composer- of npm-afhankelijkheid nodig.

## Stap 2 – Centrale regressiecontrole

Open PowerShell in de hoofdmap en voer uit:

```powershell
node bin/validate-release.js
```

De runner controleert de vereiste bestanden, PHP-runtime, syntax
(45 PHP- en 9 JavaScript-bestanden), 13 PHP-suites en 3 Node-testsuites.
Ieder PHP-testbestand draait afzonderlijk met memory_limit=128M, zonder
scanpad. De Node-tests simuleren de DOM en API. De werkelijke websites
en hun opgeslagen scanrapporten worden niet opnieuw onderzocht.

Lees de onderaan weergegeven totalen. Een ontbrekend bestand,
onleesbare testuitvoer, timeout, procesfout of mislukte regressie wordt
niet stilzwijgend als geslaagd geteld. SKIP wordt afzonderlijk geteld,
bijvoorbeeld door ontbrekende Windows-symlinks of Unix-specifiek gedrag.
Bij een mislukte eindcontrole: stoppen en eerst de oorzaak oplossen.
Bij een geslaagde eindcontrole met SKIP: beoordeel de redenen.
Vul de werkelijke totalen in het testverslag in na de test, vóór het stagen.
Vink ook de eindregressie op de roadmap pas na die bevestiging af.
De gecombineerde PHP-regressies zijn in de bouwomgeving niet uitgevoerd
omdat PHP daar niet beschikbaar was.

## Stap 3 – Git-veiligheid controleren

Voer eerst alleen leescommando's uit:

```powershell
git status --untracked-files=all
git diff --stat
git diff --check
git check-ignore storage/scans/__hkl_test__/inventory.jsonl
git ls-files -- storage/scans storage/reports storage/logs storage/cache storage/tmp
```

Verwacht bij git check-ignore de voorbeeldlocatie als uitvoer; er hoeft geen
bestand te bestaan. De laatste opdracht mag alleen bedoelde placeholders
zoals .gitkeep tonen, geen echte scan- of rapportbestanden.
De .gitignore op 3c9bdce bevat al uitsluitingen voor deze opslagmappen.
Controleer lokaal of dat nog zo is. De eerdere geschiedenis kan reeds
gepushte rapporten bevatten; .gitignore verwijdert bestaande Git-historie
niet. Gebruik geen automatische history rewrite. Bespreek eventueel
separaat het veilig verwijderen uit de geschiedenis.

Controleer ook dat er geen echte websiteconfiguraties, gevoelige paden uit
rapporten, wachtwoorden, dumps, back-ups of geüploade malware in de
wijzigingen terechtkomen. Deel alleen geschoonde testtotalen en
bestandsnamen, geen echte configuratie-inhoud.

## Stap 4 – Stage uitsluitend de bekende projectbestanden

Na beoordeling van de uitvoer van stap 3, gebruik de meegeleverde
exacte lijst. Controleer vóór het stagen of er geen onverwachte
wijzigingen aan die bestanden zijn en of er geen andere wijzigingen al
gestaged zijn.

```powershell
$paths = Get-Content docs/COMMIT_0003d_FILES.txt
$missing = @($paths | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) })
if ($missing.Count -gt 0) {
    $missing
    throw "Stop: projectbestanden ontbreken."
}
git add -- $paths
git status
git diff --cached --stat
git diff --cached --check
git diff --cached --name-only
```

De lijst bevat alleen de bekende bestanden uit 0003d 1 t/m 7, inclusief
deze lijst zelf. Geen `git add .` gebruiken. Als de gebruiker zelf nog
andere bedoelde wijzigingen heeft gemaakt, die afzonderlijk beoordelen.
Controleer ook de inhoud van de staged wijzigingen met `git diff --cached`
waar nodig. Bij whitespace-waarschuwingen alleen de aangegeven regels
herstellen en de controle herhalen.

## Stap 5 – Commit en push (pas na goedkeuring eindcontrole)

Wanneer de eindregressies en de staged bestanden in orde zijn, voer uit:

```powershell
git commit -m "Commit 0003d - TNG Scanner Foundation"
git push
git status
git log -1 --oneline
```

Bij een push-conflict niet forceren. Deel de foutmelding voor verdere
beoordeling. Verwacht uiteindelijk een schone working tree en dezelfde
commit op de lokale main en origin/main.

Met de bevestigde commit en push is 0003d afgesloten. Bewaar het
commitnummer en de schone Git-status als bevestiging. De Git-publicatie
wordt niet vooraf in de documenten als voltooid gemarkeerd; zo blijft de
working tree na de push schoon.

De eindvalidatie is geen schoonverklaring van een website of onvoorwaardelijke
vrijgave aan derden.
