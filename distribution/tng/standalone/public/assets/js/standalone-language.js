'use strict';

// UI translations only. Server diagnostics and original forensic evidence remain intact.
const TNGStandaloneLanguage = (() => {
    const english = Object.freeze({
    "Kritiek": "Critical",
    "Hoog": "High",
    "Middel": "Medium",
    "Laag": "Low",
    "Niet gemeten": "Not measured",
    "Onbekend": "Unknown",
    "Gereed om te starten": "Ready to start",
    "Bezig": "Running",
    "Afgerond": "Completed",
    "Inventarisatie": "Inventory",
    "Risicoanalyse": "Risk analysis",
    "Zekerheid (indicatief): ": "Confidence (indicative): ",
    "Bestandskenmerk": "File characteristic",
    "PHP-analyse": "PHP analysis",
    "Analyse onvolledig – handmatige controle nodig.": "Analysis incomplete — manual review required.",
    "Steekproefsgewijze bestandscontrole.": "Sampled file inspection.",
    "Markercontext: ": "Marker context: ",
    "Contextverlagingen: ": "Context reductions: ",
    " onderliggende bevindingen": " underlying findings",
    "Score: ": "Score: ",
    "Analyse onvolledig": "Analysis incomplete",
    "Geen geldig JSON-antwoord van de lokale PHP-server (HTTP ": "Invalid JSON response from the local PHP server (HTTP ",
    "De TNG-aanvraag is mislukt.": "The TNG request failed.",
    "De API retourneerde een ander scan-ID.": "The API returned a different scan ID.",
    "Er loopt al een TNG-scan in dit tabblad.": "A TNG scan is already running in this tab.",
    "Ongeldig TNG-scan-ID.": "Invalid TNG scan ID.",
    "De batch maakte geen voortgang. Open de scan opnieuw.": "The batch made no progress. Reopen this scan.",
    "Ongeldige TNG-voortgang ontvangen.": "Invalid or non-standard TNG progress received.",
    "Padinventaris wordt opgebouwd; wacht op de server.": "Building file inventory; wait for the server.",
    "Geef een lokaal scanpad op.": "Enter a local scan path.",
    "Pauze aangevraagd; de huidige stap wordt eerst veilig afgerond.": "Pause requested; the current step will finish first.",
    "Gebruik het volledige HKL-TNG-scan-ID uit de scanmap.": "Enter the complete scan ID from the scan directory.",
    "Inventarisatie wordt opgebouwd.": "Building inventory.",
    "Opgeslagen inventaris wordt geopend.": "Opening saved inventory.",
    "Scan wordt geopend…": "Opening scan…",
    "Gepauzeerd. Gebruik Open / hervat scan met hetzelfde scan-ID.": "Paused. Use Open / resume scan with the same scan ID.",
    "Gepauzeerd – opgeslagen checkpoint behouden": "Paused — saved checkpoint retained",
    "Risicoanalyse afgerond. Dit is geen schoonverklaring.": "Risk analysis completed. This does not certify the site as clean.",
    "/ (findings.jsonl en risk-summary.json)": "/ (findings.jsonl and risk-summary.json)",
    "Onderbroken. Hervat met hetzelfde ID zodra de server beschikbaar is. Als de inventaris niet klaar was, start een nieuwe scan.": "Interrupted. Resume with the same ID when the server is available. If inventory did not finish, start a new scan.",
    "Onderbroken – laatste bevestigde voortgang": "Interrupted — last confirmed progress",
    "Inventaris niet bevestigd; controleer de melding.": "Inventory not confirmed; review the message.",
    "Geen afgeronde TNG-inventaris ontvangen.": "No completed TNG inventory received.",
    "Padinventaris afgerond": "File inventory completed",
    "Niet herkend": "Not recognized",
    "Standaard TNG": "Standard TNG",
    "Analyse nog niet afgerond.": "Analysis not completed.",
    "Beperkte analysedekking: bekijk de aantallen steekproeven, onvolledige en overgeslagen onderdelen.": "Limited analysis coverage: review the counts for sampled, incomplete and skipped items.",
    "Afgerond binnen de ingestelde analysescope. Geen schoonverklaring.": "Completed within the configured analysis scope. Not a clean-site certificate.",
    "Analysedekking onbekend; controleer het rapport.": "Analysis coverage unknown; check the report.",
    "Risicoanalyse loopt.": "Risk analysis running.",
    "Rapportpagina wordt geladen…": "Loading report page…",
    "Ongeldige rapportpagina ontvangen.": "Invalid report page received.",
    "Bevindingen ": "Findings ",
    " van ": " of ",
    "Geen bevindingen voor dit filter. Dit is geen schoonverklaring.": "No findings for this filter. This does not certify the site as clean.",
    "Geen bevindingen op deze pagina.": "No findings on this page.",
    "Rapportpagina niet geladen: ": "Report page not loaded: ",
    " Gebruik Vernieuw rapport.": " Use Reload report.",
    "Ongeldige standaard-TNG-instellingen.": "Invalid standard TNG settings."
});
    const lang = typeof document !== 'undefined' && document.documentElement?.lang === 'en' ? 'en' : 'nl';
    const locale = lang === 'en' ? 'en-US' : 'nl-NL';
    const text = value => lang === 'en' && Object.hasOwn(english,value) ? english[value] : value;
    return Object.freeze({lang, locale, text, english});
})();
if (typeof module !== 'undefined' && module.exports) module.exports = TNGStandaloneLanguage;
else window.TNGStandaloneLanguage = TNGStandaloneLanguage;
