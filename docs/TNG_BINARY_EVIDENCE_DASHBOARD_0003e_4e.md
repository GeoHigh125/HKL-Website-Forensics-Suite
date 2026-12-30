# Commit 0003e — Bestand 4e: Binary Evidence & Dashboard Integration

## Uitgangspunt

Praktijkvalidatie 4d op TNG 15.0.4, scan
HKL-TNG-20261230-140849-877b3941c9 (30 december 2026):
9.848 bestanden, 158 bevindingen, 0 kritiek / 75 hoog / 15 middel /
68 laag. De aanvullende review leverde 85 prioriteitscontroles,
10 contextcontroles en 63 reguliere controles. Daarvan bleven 71
hoge bevindingen in prioriteitscontrole; vier hoge kregen
contextcontrole maar behielden hun oorspronkelijke hoge ernst.
14 lage meldingen kregen eveneens prioriteitscontrole.
Alle 105 geselecteerde binaire bestanden werden binnen de
leesgrenzen geïnspecteerd. De vier JPEG-trailers bleven
unidentified-data; geen bewijs van een veilige of kwaadaardige inhoud.

## Architectuur en besluit

De suite blijft de centrale ontwikkelrepository. De beide TNG-
dashboardvarianten gebruiken één gedeelde browsercomponent:
public/assets/js/binary-review-panel.js en gedeelde dashboard-CSS.
De bestaande optionele Node-diagnostiek (4c/4d) wordt hergebruikt.
De PHP Precision Detection Engine, analyseroutines, risicoscores,
detectieversie binary-context-4b en bestaande rapportage blijven
inhoudelijk ongewijzigd. Geen herimplementatie van de parser in PHP,
geen verplichte Node.js-installatie voor de normale PHP-scanner,
geen opdrachtuitvoering vanuit de browser of PHP-server.

De aanvullende review is een expliciete lokale import.
De gebruiker kiest een JSON-detailrapport van de eigen afgeronde
scan. De browser toont de 3 controleprioriteiten, de matrix met
oorspronkelijke ernst, aantallen onderzochte bestanden, controlefilter,
paginering (25 per pagina), originele score en indicatieve zekerheid,
binaire structuurkenmerken en de redenen. De oorspronkelijke
risicotabel blijft afzonderlijk aanwezig en onveranderd.
De interface ondersteunt beide talen van de standalone editie.

Het nieuwe alleen-lezen reference-endpoint draait onder dezelfde
lokale JSON POST-beveiliging, scan-ID-controles, edition policy en
scanvergrendeling. Het gebruikt uitsluitend vastgelegde scanopslag:
geen bronpad uit het verzoek, geen bronlezing en geen upload.
De referentie controleert de inventarishash, volledige oorspronkelijke
JSONL-rapporthash, aantallen en de geordende SHA-256-projectie van
relatieve padnaam, ernst, score en zekerheid.
Het detailrapport heeft sinds 4e een reference en originele record-
nummers, waardoor de browser de gehele rijprojectie en matrix kan
controleren. Een verkeerd scan-ID, gewijzigde score, ontbrekende rij,
andere inventaris- of rapporthash of inconsistentie blokkeert import.
Verkeerde/overgrote/ongeldige rapporten krijgen geen succesmelding.
Bij nieuwe scan/import of wissen worden oude gegevens verwijderd.
Geen wijziging van oorspronkelijke scanbestanden; geen impliciete
reparatie vanuit deze route. De browser verstuurt alleen het scan-ID,
niet de inhoud van het geselecteerde rapport. Limieten: 8 MiB lokaal
JSON-detailrapport, maximaal 10.000 bevindingen, 32 MiB inventaris-
en oorspronkelijk rapportbudget.

De koppeling controleert overeenstemming van opgeslagen bevindingen,
niet de authenticiteit van elke geïmporteerde conclusie. Het rapport
is een handmatig advies, geen ondertekend bewijs of schoonverklaring.
De TNG-pad-inventaris kent geen historische bronbestand-hashes.
JPEG- en PDF-verificatie blijven beperkt; PNG-filterrijen zijn
geen volledige reconstructie. De oorspronkelijke risico's blijven
zichtbaar en leidend. Gebruik stabiele lokale bronkopieën en
ongewijzigde scanopslag; geen actieve website.

## Installatie

Pak het ZIP-bestand uit in de ontwikkelrepository
D:\Development\HKL-Website-Forensics-Suite, naast 4d, en bevestig
het vervangen van de genoemde projectbestanden. Geen bestanden
in de TNG-bronmap of oude tijdelijke standalone kandidaat plaatsen.
Er zijn geen Composer-afhankelijkheden toegevoegd.
De nieuwe optionele Node-reviewpolicy heeft een ontwikkelvariant
en een afzonderlijk vastgelegde standaardvariant. De kandidaat
weigert interne en niet als standaard gemarkeerde scans in de
diagnostiek, evenals in de PHP-runtime. Er worden geen tests,
fixtures, scanresultaten, brondata of privémappen geëxporteerd.

## Validatie in de ontwikkelrepository

PowerShell vanuit de ontwikkelrepository, terwijl de scanner gestopt is:

```powershell
node --test tests/TNGBinaryVerificationRegression.js tests/TNGBinaryReviewRegression.js tests/TNGBinaryDashboardIntegrationRegression.js tests/TNGReleaseBuilderRegression.js tests/TNGDistributionHygieneRegression.js tests/TNGStandaloneBrowserRegression.js tests/TNGDashboardBrowserRegression.js
php -l app/Http/Controllers/TNGDashboardController.php
php -l app/Modules/TNG/BatchTNGRiskScanner.php
php -d memory_limit=128M tests/TNGBatchRiskRegression.php
php -d memory_limit=128M tests/TNGStandaloneHttpRegression.php
```

In de ontwikkelfixture (Node.js 24.24.0): 138/138 JS-tests
geslaagd, waaronder 24 nieuwe tests (22 nieuwe dashboardtests,
2 aanvullende reviewtests). Op Windows kunnen de bestaande
symlinktests worden overgeslagen wegens ontbrekende ondersteuning.
De 29 batchtests en 9 HTTP-tests moeten op de eigen PHP-installatie
worden uitgevoerd; de ontwikkelomgeving heeft geen PHP-runtime.
De HTTP-tests oefenen alleen een lokale tijdelijke TNG-fixture uit,
geen actieve website. PHP- en daadwerkelijke browserpraktijkvalidatie
op Windows staan nog open. Microsoft Defender is niet beschikbaar
in de ontwikkelomgeving; bij een waarschuwing stoppen en onderzoeken,
niet de bescherming uitschakelen.

## Schone kandidaat bouwen

```powershell
node bin/tng-release-builder.js check
$candidate = (node bin/tng-release-builder.js build --path-only)
$candidate
node bin/tng-release-builder.js verify "$candidate"
& (Join-Path $candidate 'start-tng.cmd') -CheckOnly
```

Verwacht: 40 vastgelegde bronbestanden, 21 PHP-classes;
46 exacte kandidaatbestanden (44 payload), versie 0.1.0-dev.4e.
De bronlock blijft vast gepind; geen automatische goedkeuring van
onverwachte code of dependency-wijzigingen.
De builder- en verificatietests bouwden echte schone kandidaten;
publieke distributie blijft geblokkeerd (licentie/toestemming).
Controleer de pristine kandidaat vóór het scannen. Een kandidaat
met lokale rapportage is daarna terecht niet meer pristine.

## Praktijkscan zelfstandige kandidaat

```powershell
& (Join-Path $candidate 'start-tng.cmd')
```

Start een nieuwe TNG-scan op dezelfde stabiele lokale kopie van
15.0.4. Gebruik geen netwerkbron. De basisscan heeft nog altijd
geen Node.js nodig. Noteer de scan-ID en risicotelling. De vorige
4b/4d telling kan alleen gelijk worden verwacht indien bron en
instellingen ongewijzigd zijn. Sluit de server na de afgeronde
scan met Enter in de starter (of Ctrl+C).

Maak daarna, in de PowerShell waarin de kandidaatvariabele
beschikbaar is, het lokale detailrapport. De volgende opdracht
selecteert de nieuwste scanmap van de zojuist gebouwde kandidaat;
controleer dat Name overeenkomt met de afgesloten scan-ID.

```powershell
$scan = Get-ChildItem -LiteralPath (Join-Path $candidate 'storage\scans') -Directory |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
$scan.Name
$source = 'E:\back_HKL_Public_2026-07-07\historischekringlosser.nl\public_html\genealogie'
$detail = node (Join-Path $candidate 'bin\tng-binary-review.js') export "$($scan.FullName)" "$source"
if ($LASTEXITCODE -eq 0) { $detail }
```

Vanaf 4e.1 schrijft Node.js het UTF-8-detailrapport rechtstreeks.
De eerdere PowerShell-tekstpipeline is vervallen; zie
TNG_UTF8_EXPORT_0003e_4e.1.md. Alleen bij succesvolle diagnose
wordt het nieuwe detailrapport teruggegeven.
Bewaar dit rapport buiten de scanbron en kandidaat. Het bevat
relatieve bestandspaden die persoonsgegevens kunnen bevatten.
Deel uitsluitend anonieme tellingen of geredigeerde screenshots.

```powershell
& (Join-Path $candidate 'start-tng.cmd')
```

Open dezelfde afgeronde scan via Open / hervat scan (scan-ID).
Ga naar Aanvullende binaire controle, selecteer het zojuist gemaakte
JSON-bestand. Controleer de matrix, de drie groepen, de filter en
paginering. Oorspronkelijke risicotelling en score blijven staan.
Wis het overzicht of sluit het tabblad om de import te verwijderen.
Een browserherstart vereist opnieuw selecteren; geen localStorage
of automatische export. Desgewenst verwijder het tijdelijke JSON-
bestand nadat het niet meer nodig is.

Stuur alleen het resultaat van de tests en de geaggregeerde telling.
Geen Git-commit of openbare verspreiding totdat de praktijkcontrole
en resterende releasevoorwaarden zijn afgerond.
