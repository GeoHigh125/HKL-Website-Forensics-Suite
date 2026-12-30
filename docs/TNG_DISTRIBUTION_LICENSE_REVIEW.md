# TNG Scanner Distribution — vrijgave- en licentiecontrole

Status: **openbare vrijgave geblokkeerd** (30 december 2026).

De standalone versie 0.1.0-dev.4e.1 is een interne testkandidaat. Dit
document legt openstaande besluiten vast; het verleent geen licentie of
toestemming en verandert de release-lock niet.

## Gecontroleerde technische gegevens

- Referentiecommit 0003d: 9bb509b8ee0325cd67cd957052d7913d477836a4.
- In de eerder gecontroleerde composer.json staat MIT; in de gecontroleerde
  Git-boom ontbrak een LICENSE-bestand. Dit is geen bevestiging van rechten
  of toestemming voor de volledige distributie.
- De vaste builder controleert composer.json en composer.lock: alleen PHP
  als vereiste, geen externe Composer-pakketten. De autoloader wordt
  gegenereerd. PHP, Node.js, TNG en echte website-data worden niet meegeleverd.
- Bronlock: public_release=false, license_status=unconfirmed.
- De historische planning: export_enabled=false. De builder kan alleen
  een privé-testkandidaat bouwen; release/publish worden geweigerd.
- De kandidaat bevat NOT_FOR_DISTRIBUTION.txt en een waarschuwing in README.

## Nog te bevestigen door HKL / rechthebbenden

| Controle | Status |
| --- | --- |
| Wie kan namens de rechthebbende(n) de scannerbron vrijgeven? | Open |
| Welke licentie en welke copyrightvermelding zijn gewenst? | Open |
| Is gebruik van alle meegeleverde onderdelen, naam en eventuele merken beoordeeld? | Open |
| Is distributie aan andere TNG-beheerders expliciet toegestaan? | Open |
| Zijn eventuele licentieverplichtingen en vermeldingen geverifieerd? | Open |
| Zijn broninhoud, geschiedenis van eventueel te publiceren repository en kandidaat privacybewust beoordeeld? | Open |
| Is een aparte releasebeslissing na representatieve tests genomen? | Open |

Noteer een feitelijk besluit van de bevoegde betrokkenen in een volgende
afzonderlijke wijziging. Voeg geen LICENSE toe op basis van uitsluitend
de composer-metadata. Pas de lock en openbare-gate pas aan in een
afzonderlijke gecontroleerde release-stap nadat de voorwaarden bevestigd
zijn. Geen release-tag, openbare GitHub-release, openbare repository,
installerpublicatie of verzending van de kandidaat aan derden in 0003e.

De ontwikkel-Git-cycle mag na geslaagde eindcontrole lokaal worden
afgerond. Een push naar origin is alleen bedoeld voor een vooraf
bevestigde private repository waarvoor HKL de interne bronopslag en de
toegang heeft goedgekeurd. De scopecontrole bevestigt niet de zichtbaarheid
van een remote repository, de rechten of afwezigheid van gevoelige data in
Git-geschiedenis. Bij twijfel: lokale commit behouden, niet pushen.
