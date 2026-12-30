# Commit 0003e — TNG Scanner Distribution

## Bestand 1 — Distribution Foundation & Release Profile

Datum: 30 december 2026

Referentie: commit 0003d, 9bb509b8ee0325cd67cd957052d7913d477836a4

### Doel

Een afzonderlijke, lokaal uitvoerbare TNG-scanner voorbereiden die andere
TNG-beheerders kunnen gebruiken voor statische bestandscontrole van hun eigen
stabiele, lokale websitekopie. De algemene HKL Website Forensics Suite blijft
bestaan. Dit ontwikkelpakket is geen eindgebruikersrelease.

De distributie mag geen kopie van TNG-software, genealogische gegevens, website-
configuratie, HKL-scanresultaten, bestaande vendor-map of Git-geschiedenis bevatten.
Ook een afwezigheid van zulke gegevens in het latere pakket moet daadwerkelijk
worden gecontroleerd; het profiel alleen bewijst dit niet.

### Bestandsinventaris

| Bestand | Functie |
| --- | --- |
| distribution/tng/profile.json | Vastgelegd planningprofiel en expliciete bronkandidaten |
| bin/tng-distribution-check.js | Leest profiel en controleert bronpaden tegen Git |
| tests/TNGDistributionProfileRegression.js | Zelfstandige regressietests |
| docs/TNG_DISTRIBUTION_0003e.md | Dit ontwikkel- en testverslag |

De 33 bronkandidaten bestaan als reguliere Git-bestanden in commit 0003d:
17 hergebruikkandidaten en 16 kandidaten met verplichte inhoudelijke review.
Zeven beoogde uitvoerbestanden staan apart beschreven. De lijst is een
startpunt voor dependency- en privacyreview, geen definitieve release-allowlist.
Bij latere stappen kan de gecontroleerde lijst bewust worden uitgebreid.

### Beoogde standaardeditie

- Alleen TNG, mapprofiel standard; historische HKL-incidentindicatoren uit.
- Geen HKL-specifieke mapnamen, herkenningsregels, instellingen of bronpaden in
  het uiteindelijke openbare pakket, tenzij bewust als algemene regel beoordeeld.
- Alleen lokale bediening op loopback; geen installatie op de webserver.
- Leest websitekopie zonder bestanden te wijzigen, te verwijderen of uit te voeren.
- Maakt eigen rapporten uitsluitend in de aparte scanneropslag.
- Behoudt de generieke statische PHP-analyse, locatiecontrole en begrensde
  bestandsprobes. Waarschuwt zichtbaar als dekking beperkt of onvolledig is.
- Nederlandse en Engelstalige handleiding zijn voorgesteld.
- Windows-starter met lokaal geïnstalleerde PHP; geen PHP-runtime of TNG-software
  in het pakket. Definitieve runtime-eisen volgen na validatie.
- Releaseversie, distributietoestemming en licentie nog bevestigen.

De bovengenoemde eigenschappen zijn release-eisen. Bestand 1 implementeert
uitsluitend het planningprofiel en de broninventariscontrole. De echte
standalone runtime, isolatie en export worden in volgende stappen gebouwd.

### Uitvoering op Windows

1. Open de bestaande projectmap in VS Code en gebruik de PowerShell-terminal.
2. Pak het ZIP-bestand uit in de hoofdmap van het ontwikkelproject. Behoud de
   relatieve mappen. Er zijn geen wijzigingen aan bestaande scannerbestanden.
3. Voer uit:

    node --test tests/TNGDistributionProfileRegression.js
    node bin/tng-distribution-check.js

Git en Node.js moeten op PATH staan. PHP of de lokale browser-server is voor deze
stap niet nodig. Voer dit vanuit de repository uit, niet vanuit een websitekopie.

De regressietests controleren het profiel, de bronlijst, ongeldige paden,
standaardpolicy, reviewvereisten, Git-modes, afwijkingen van de referentiecommit,
lokale wijzigingen en symbolische links. De tijdelijke Git-fixture bevat alleen
zelfgemaakte testbestanden en wordt verwijderd.

Verwacht: 16 geslaagd, 0 mislukt. De linktest mag op Windows uitvallen met een
expliciete SKIP indien symbolische links niet beschikbaar zijn.

De tweede opdracht geeft per bronkandidaat een resultaat. Bij een ongewijzigde
checkout van commit 0003d staan er 33 OK-regels, de vijf releasevoorwaarden en:

    Export toegestaan: NEE
    Geen bestanden geëxporteerd, geen websites gescand.
    DISTRIBUTIEFUNDAMENT GEREED — PUBLICATIE NOG GEBLOKKEERD.

Een gewijzigde kandidaat (in HEAD of in de werkmap), een ontbrekend bestand of
een Git-link geeft een foutmelding en exitcode != 0. De tool controleert
Git-metadata en gewone lokale bestandspaden, geen inhoudelijke licentie- of
privacy-audit. Git moet de werkmapwijzigingen normaal kunnen waarnemen; dit is
geen controle op speciale Git-indexflags, manipuleerbare lokale tooling of
gelijktijdige bestandswijzigingen. Dit is geen exportbeveiliging van een
uiteindelijke release.

### Voorgestelde opbouw van commit 0003e

| Stap | Resultaat |
| --- | --- |
| 1 — Distribution Foundation & Release Profile | Planning, broninventaris, afgeschermde exportstatus |
| 2 — Standard TNG Policy & HKL Isolation | Generieke policy afdwingen in alle uitvoeringsroutes, tests op isolatie |
| 3 — Standalone Dashboard & Starter | Zelfstandige TNG-bediening, lokale starter, gebruikersinstructie |
| 4 — Clean Release Builder | Gecontroleerde schone build, inhoudsmanifest, SHA-256, uitsluitings- en dependencytests |
| 5 — Distribution Validation & Git-cycle | Geïsoleerde installatie, regressies, praktijktest, privacy-/licentiecontrole en versievoorstel |

Geen daadwerkelijke eindgebruikersdistributie voordat de voorwaarden zijn
afgerond en HKL de publicatie heeft bevestigd.

### Licentiecontrole

De composer.json van de referentiecommit vermeldt MIT. In de Git-boom van
deze commit ontbreekt een LICENSE-bestand. Voor verspreiding moeten de
licentiekeuze, rechthebbende(n) en eventuele afhankelijkheidsvermeldingen
worden bevestigd en gedocumenteerd. Dit bestand verleent geen nieuwe licentie.

### Validatie van bestand 1

- Node-syntaxiscontrole: geslaagd.
- Node-regressietests: 16/16 geslaagd, 0 overgeslagen, 0 mislukt in de
  voorbereidingsomgeving, inclusief een echte tijdelijke Git-repository.
- Referentieboominventaris gecontroleerd: 33/33 bronkandidaten aanwezig als
  reguliere Git-bestanden.
- Eerdere scannerregressies (commit 0003d): 470/476 geslaagd, 6 overgeslagen,
  0 mislukt volgens het door HKL aangeleverde eindvalidatieverslag. Deze
  bestaande tests zijn voor dit pakket niet opnieuw uitgevoerd.
- Lokale controle in de Windows-ontwikkelomgeving: nog uit te voeren.
- Geen website gescand, geen scanneruitvoeringscode gewijzigd, geen release
  gebouwd, geen wijzigingen aan GitHub aangebracht.
- Geen schoonverklaring van een TNG-installatie of bewijs van volledige
  detectiedekking.

Git-cycle wordt pas na de eindvalidatie van commit 0003e uitgevoerd.

**Afsluiting bestand 5:** Bovenstaande profielcatalogus is de historische
planning. De actuele gecontroleerde privé-kandidaat gebruikt
`distribution/tng/release-sources.json` en de vaste clean builder.
Gebruik `node bin/tng-release-builder.js check` en de eindvalidator uit
[FINAL_VALIDATION_0003e.md](FINAL_VALIDATION_0003e.md); de oude
bronvergelijking met 0003d zal bewust gewijzigde bronnen signaleren.
Dit wijzigt de geblokkeerde publicatiestatus niet.
