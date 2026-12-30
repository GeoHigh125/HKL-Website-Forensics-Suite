# Testverslag — Commit 0003e: TNG Scanner Distribution

Datum: 30 december 2026

Kandidaat: 0.1.0-dev.4e.1 (uitsluitend intern testen).

## 1. Gecombineerde validatie in voorbereidingsomgeving

| Controle | Resultaat |
| --- | --- |
| JavaScript-regressies, 12 testbestanden | 202/202 geslaagd, 0 mislukt, 0 skips |
| JavaScript-syntax (inclusief variant) | 29/29 geslaagd |
| PHP-syntax (60 geconfigureerde bestanden) | Niet hier uitgevoerd: PHP-runtime ontbreekt |
| PHP-regressies (17 groepen) | Niet hier uitgevoerd: PHP-runtime ontbreekt |
| Bronlock en dependency-evidence | 40 gecontroleerde bronnen, 21 lokale PHP-classes, geen externe Composer-pakketten |
| Schone build en verificatie | 46/46 exacte bestanden, 44 payload; 0.1.0-dev.4e.1 |
| Eigen tijdelijke Git-fixtures | Geslaagd als onderdeel van de 202 JS-tests |
| Windows-launcher, PHP/Node HTTP-integratie | Niet in voorbereidingsomgeving; Windows-resultaten in § 4 |
| Werkelijke project-Git-status, commit en push | Nog te bevestigen door beheerder |

Node.js 24.24.0 in de voorbereidingsomgeving. De testfixture is opgebouwd
uit bekende projectbronnen en opeenvolgende patches; geen toegang tot
de eigen Windows-working tree of daadwerkelijke PHP-runtime. De
JavaScript-suites zijn daadwerkelijk uitgevoerd. De 17 PHP- en 12 JS-
groepen staan in de centrale validator. De gecombineerde syntaxis-
verwachting is 89 controles; geen geslaagde PHP-controle geclaimd.
De standaardtest heeft 5 tellingen en omvat een kindtest van 13;
deze worden niet dubbel geteld. De HTTP-test bevat 10 cases en bouwt
nu een echte clean kandidaat in plaats van alleen een preview.

De JS-testset bevat de eerdere MediaWiki/TNG-dashboard- en performance-
tests, planning-, isolatie-, standalone-, builder- en hygiënetests,
binaire verificatie, review, import/export en 11 finale
regressietests. In de eindrunner worden de JS-groepen afzonderlijk
geteld. Windows kan eerdere linktests door OS-beperkingen overslaan;
controleer de redenen, niet alleen het totaal.

## 2. Eerder gerapporteerde validatiemomenten

Dit zijn feitelijke eerdere gebruikersresultaten; geen nieuwe
uitvoeringen in deze omgeving. Niet optellen tot de finale telling.

| Stap | Resultaat |
| --- | --- |
| 0003d volledige regressies | 470/476 geslaagd, 6 overgeslagen, 0 mislukt; 54/54 syntax |
| 0003e-1 profiel | 15/16 geslaagd, 1 OS-afhankelijke link-skip |
| 0003e-2 standaardpolicy | Beide toegevoegde testgroepen geslaagd volgens beheerder |
| 0003e-3 starter | Preflight, bediening en praktijkcontroles geslaagd volgens beheerder |
| 0003e-4 clean builder | 18/19 geslaagd, 1 symlink-skip |
| 0003e-4a batchtest na correcties | 28/29 geslaagd, 1 symlink-skip |
| 0003e-4b.1 | Teststappen geslaagd met bestaande link-skip; kandidaat verified |
| 0003e-4c | 105/105 geselecteerde bestanden onderzocht, geen onvolledige verificatie |
| 0003e-4d | Reviewprioriteiten zonder wijziging van oorspronkelijke scores |
| 0003e-4e | Browserimport en reviewweergave geslaagd na correcte UTF-8-export |
| 0003e-4e.1 | Directe export, weigering verkeerde scan en koppeling juiste scan geslaagd |

De 4e.1-export- en importpraktijk is aangetoond door de gebruiker:
de oude via PowerShell-tekstverwerking gemaakte export had een afwijkende
rijhash terwijl de ruwe rapport- en inventarishashes overeenkwamen;
directe UTF-8-export werkte. De precieze gewijzigde bytes zijn niet
vastgesteld. Vervolgens werd een rapport van een eerdere scan bij een
nieuwe scan correct geweigerd met [wrong-scan]. Een nieuw geëxporteerd
detailrapport van dezelfde afgeronde scan werd wel geaccepteerd.

## 3. Praktijkmetingen en interpretatie

De MediaWiki-praktijktest uit 0003d verwerkte 46.044 records, 26 bevindingen
(1 kritiek, 1 hoog, 3 middel, 21 laag). De vergelijking van de
performance-optimalisatie bevestigde identieke inventarisrecords inclusief
per-bestand SHA-256 en identieke bevindingen. Inventory-checkpointtijd
ging van 415 naar 50 seconden, risicocheckpointtijd bleef 38 seconden.
Dat zijn checkpointmetingen, geen zuivere CPU- of browsertijd.

De TNG-standaardpraktijk in de 4b/4e-kandidaat gebruikte een oudere
lokale TNG 15.0.4-back-up. In 4e waren 9.848 bestanden geïnventariseerd,
1.199 PHP-kandidaten afgerond, 1.931 steekproefsgewijze probes en 0
onvolledige/mislukte records. De vorige 0003d-bron had 9.847 paden;
een gewijzigde inventaris is niet zonder meer exact vergelijkbaar.

De 4b/4e/4e.1-praktijkreview liet de volgende oorspronkelijke telling
en afzonderlijke handmatige controleprioriteiten zien:

| Controleprioriteit | Kritiek | Hoog | Middel | Laag | Totaal |
| --- | ---: | ---: | ---: | ---: | ---: |
| Prioriteit | 0 | 71 | 0 | 14 | 85 |
| Context | 0 | 4 | 0 | 6 | 10 |
| Regulier | 0 | 0 | 15 | 48 | 63 |
| Totaal | 0 | 75 | 15 | 68 | 158 |

105/105 geselecteerde binaire bestanden onderzocht binnen de
aangegeven grenzen, 0 onvolledig. De 4c-verificatie vond geen
volledige PHP-openingstag in deze 105 geselecteerde bestanden,
wel incidentele raw byteparen en afwijkende/onbevestigde
structuren. Vier JPEG-trailers behielden onbekende extra gegevens.
Dat betekent niet dat die bestanden veilig zijn en niet dat de
andere bronbestanden malwarevrij zijn. Geen score of bevinding is
verwijderd op basis van deze import.

## 4. Lokale Windows-eindvalidatie van Bestand 5 en herstel 5a

Werkelijk door de beheerder aangeleverde resultaten:

| Controle | Resultaat |
| --- | --- |
| Syntax | 89/89 geslaagd |
| PHP | 521/527 geslaagd, 6 skips, 0 mislukt |
| JS | 194/201 geslaagd, 3 skips, 4 mislukt |
| Totaal | 715/728 geslaagd, 9 skips, 4 mislukt |
| Schone PHP HTTP-integratie | 10/10 geslaagd |
| Standaardpolicy | 5/5 inclusief geneste 13/13 |
| Eindvalidatie | Nog niet geslaagd: alleen Git-fixtures |

De skips betreffen acht niet-beschikbare symbolische-linktests
(vijf PHP, drie JS) en één Unix-specifieke PHP-padtest. De vier
Git-fixturetests faalden op de melding dat de controle vanuit de
hoofdrepository moet worden uitgevoerd; het padvergelijkingsprobleem
is naar verwachting veroorzaakt door Windows-padrepresentaties,
waaronder mogelijke 8.3-aliases. Er is geen scan- of detectiefout.
Bestand 5a vervangt de absolute padtekstvergelijking door Git's
eigen worktree- en prefixcontrole en gebruikt native realpath
voor de reguliere bestandscontrole. De extra test toetst weigering
van een submap. De 11 finale tests en alle 202 JS-regressies slagen
in de voorbereidingsomgeving. De Windows-hertest hieronder bevestigt
het herstel.

### Definitieve Windows-hertest na Bestand 5a

| Controle | Geslaagd | Overgeslagen | Mislukt |
| --- | ---: | ---: | ---: |
| Syntax | 89/89 | 0 | 0 |
| PHP-regressies (17 groepen) | 521/527 | 6 | 0 |
| JavaScript-regressies (12 groepen) | 199/202 | 3 | 0 |
| **Regressies totaal** | **720/729** | **9** | **0** |
| Finale Git-fixtures (in JS-totaal) | 11/11 | 0 | 0 |

Testgroepen met fout of ontbrekend resultaat: 0.
De eindvalidator meldde geslaagd met overgeslagen tests.
De acht linktests en één Unix-specifieke padtest uit de eerder
beoordeelde SKIP-uitvoer zijn niet als geslaagd geteld. De resterende
platformdekking maakt deze interne ontwikkelvalidatie niet ongeldig,
maar is geen bewijs dat de overgeslagen scenario's onder alle
omstandigheden werken.

De beheerder rapporteerde eerder Node.js 26.4.0 voor de Windows-run;
PHP 8.4.27 is bij de finale preflight bevestigd. De precieze Node- en
Git-versies zijn in de laatste einduitvoer niet opnieuw vermeld.

### Definitieve schone kandidaat en Windows-preflight

| Controle | Resultaat |
| --- | --- |
| Broncontrole | Geslaagd, 40 vastgelegde bronbestanden |
| Afhankelijkheden | Geen externe Composer-pakketten, 21 lokale PHP-classes |
| Clean build | Geslaagd, nieuwe tijdelijke kandidaat |
| Integriteitsverificatie | Geslaagd, 46 exacte bestanden (44 payload) |
| Versie | 0.1.0-dev.4e.1 |
| Windows-starter -CheckOnly | PHP 8.4.27, Standard TNG policy OK, Preflight OK; geen server gestart |
| Openbare verspreiding | Geblokkeerd, licentie onbevestigd |

Deze resultaten zijn afkomstig uit de door de beheerder aangeleverde
PowerShell-uitvoer, niet uit een nieuwe lokale uitvoering in de
voorbereidingsomgeving. Het eerdere praktijkbewijs uit 4e.1 blijft
geldig voor deze ongewijzigde runtimekandidaat. Er is geen nieuwe
volledige websitescan uitgevoerd voor de documentatieafsluiting.

### Bestand 5b: opslagplaceholder in de echte repository

De werkelijke pre-stage-controle werd geblokkeerd door een verschil in
de exacte naam van de tijdelijke opslagmap. De beheerder toonde vijf
gevolgde .gitkeep-bestanden (cache, logs, reports, scans en temp); het
voorbeeldscanbestand was correct genegeerd. De checker kende ten
onrechte tmp in plaats van temp. Bestand 5b corrigeert uitsluitend die
placeholder en laat de bronlock, de staginglijst met 78 paden en de
scanner ongewijzigd. De bestaande Git-fixtures testen nu alle vijf
placeholders en weigeren gewone bestanden in scans/temp en de
onbedoelde tmp-placeholder. Het aantal regressiegevallen blijft gelijk.
De eerder gerapporteerde volledige Windows-eindvalidatie betreft 5a;
voor 5b moet de beheerder de gerichte 11 Git-/validatieregressies en
pre-stage-controle nog bevestigen.

## 5. Nog te registreren voor definitieve interne afsluiting

- Gecombineerde eindvalidatie, SKIP-beoordeling en clean preflight: bevestigd zoals hierboven.
- Git-scopecontrole pre-stage en staged, diff en privacycontrole: nog open.
- Lokale commitnummer en status: nog open.
- Push naar bevestigde private repository: alleen indien toegestaan.
- Openbare distributietoestemming en licentie: open; geen release.

Zie FINAL_VALIDATION_0003e.md voor de uitvoeringsvolgorde en
TNG_DISTRIBUTION_LICENSE_REVIEW.md voor de afzonderlijke releasebeslissing.

Geen aanvulling met echte webpaden, bronbestanden, wachtwoorden, ruwe
rapporten of persoonsgebonden genealogische gegevens in dit testverslag.
