<?php

declare(strict_types=1);

namespace HKL\Forensics\Core\Detection;

final class SafeContext
{
    /**
     * Bekende veilige of verklaarbare domeinen.
     *
     * Deze domeinen leveren geen automatische vrijstelling op,
     * maar voorkomen dat gewone documentatie-URL's als verdacht
     * worden aangemerkt.
     *
     * @var list<string>
     */
    private const SAFE_DOMAINS = [
        'mediawiki.org',
        'www.mediawiki.org',
        'wikimedia.org',
        'www.wikimedia.org',
        'foundation.wikimedia.org',
        'github.com',
        'www.github.com',
        'raw.githubusercontent.com',
        'gitlab.com',
        'packagist.org',
        'repo.packagist.org',
        'getcomposer.org',
        'php.net',
        'www.php.net',
        'pear.php.net',
        'gnu.org',
        'www.gnu.org',
        'w3.org',
        'www.w3.org',
    ];

    /**
     * Paden waarin bepaalde functies vaak legitiem voorkomen.
     *
     * Deze paden worden niet uitgesloten van analyse.
     * Ze leveren alleen contextuele scoreverlaging op.
     *
     * @var array<string, int>
     */
    private const PATH_SCORE_REDUCTIONS = [
        'vendor/' => 10,
        'tests/' => 15,
        'test/' => 15,
        'maintenance/' => 5,
        'extensions/' => 0,
        'skins/' => 0,
        'languages/' => 5,
        'includes/' => 0,
    ];

    /**
     * Een bestandsnaam en bestandslocatie vormen
     * geen bewijs dat een bestand veilig is.
     *
     * Deze methode blijft voorlopig beschikbaar
     * voor compatibiliteit met bestaande modules.
     *
     * Een toekomstige integriteitscontrole kan
     * bekende originele bestanden verifiëren.
     */
    public function isSafeFilenameContext(
        string $relativePath,
        string $filename
    ): bool {
        return false;
    }

    /**
     * Bekende test- of ontwikkelcontexten.
     *
     * @var list<string>
     */
    private const TEST_CONTEXTS = [
        '/tests/',
        '/test/',
        '/phpunit/',
        '/phan/',
        '/benchmarks/',
        '/benchmark/',
        '/examples/',
        '/example/',
        '/fixtures/',
        '/fixture/',
    ];

    /**
     * Geeft de contextuele scoreverlaging voor een bestandspad.
     */
    public function pathScoreReduction(
        string $relativePath
    ): int {
        $normalized = $this->normalizePath(
            $relativePath
        );

        $reduction = 0;

        foreach (
            self::PATH_SCORE_REDUCTIONS
            as $prefix => $points
        ) {
            if (
                str_starts_with(
                    $normalized,
                    $prefix
                )
            ) {
                $reduction = max(
                    $reduction,
                    $points
                );
            }
        }

        if ($this->isTestContext($normalized)) {
            $reduction = max(
                $reduction,
                15
            );
        }

        /*
        * Een risicolocatie krijgt nooit een
        * contextuele scoreverlaging.
        */
        if ($this->isRiskLocation($normalized)) {
            return 0;
        }

        return $reduction;
    }


    /**
     * Controleert of een pad onderdeel is van een test-,
     * benchmark- of ontwikkelcontext.
     */
    public function isTestContext(
        string $relativePath
    ): bool {
        $normalized = '/'
            . trim(
                $this->normalizePath(
                    $relativePath
                ),
                '/'
            )
            . '/';

        foreach (self::TEST_CONTEXTS as $segment) {
            if (
                str_contains(
                    $normalized,
                    $segment
                )
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Controleert of een URL naar een bekend veilig domein wijst.
     */
    public function isSafeUrl(
        string $url
    ): bool {
        $host = parse_url(
            trim($url),
            PHP_URL_HOST
        );

        if (
            !is_string($host)
            || $host === ''
        ) {
            return false;
        }

        $host = strtolower(
            rtrim($host, '.')
        );

        foreach (self::SAFE_DOMAINS as $safeDomain) {
            if (
                $host === $safeDomain
                || str_ends_with(
                    $host,
                    '.' . $safeDomain
                )
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Classificeert het relatieve bestandspad op basis van de mapfunctie.
     *
     * upload:  afbeeldingen- en uploadopslag;
     * runtime: cache- en tijdelijke opslag;
     * source:  herkende MediaWiki-code- of testnamespace;
     * ordinary: geen specifiek locatiesignaal.
     *
     * Een broncodecontext is uitsluitend een uitzondering op de
     * locatie-indicator. De inhoudelijke PHP-detectie blijft altijd actief.
     *
     * De inventariscategorie is een aanvullende aanwijzing voor afwijkende
     * opslaglocaties. Een expliciete broncodecontext krijgt voorrang boven
     * deze aanwijzing. De analyzer kan ook zonder inventariscategorie
     * dezelfde padregels toepassen.
     *
     * @return 'upload'|'runtime'|'source'|'ordinary'
     */
    public function classifyLocation(
        string $relativePath,
        ?string $directoryCategory = null
    ): string {
        $segments = array_values(array_filter(
            explode('/', $this->normalizePath($relativePath)),
            static fn (string $segment): bool => $segment !== '' && $segment !== '.'
        ));

        // Het laatste segment is een bestandsnaam, nooit een opslagmap.
        array_pop($segments);

        $uploadDirectories = ['images', 'upload', 'uploads'];
        $runtimeDirectories = ['cache', 'tmp', 'temp'];
        $prefix = '';
        $hasSourceContext = false;
        $hasRuntimeLocation = false;

        // Ongebruikelijke relatieve paden met '..' krijgen nooit een
        // automatische uitzondering voor de broncode-namespace.
        $allowSourceContext = !in_array('..', $segments, true);

        foreach ($segments as $segment) {
            $prefix = $prefix === '' ? $segment : $prefix . '/' . $segment;

            if (!in_array($segment, $uploadDirectories, true)
                && !in_array($segment, $runtimeDirectories, true)
            ) {
                continue;
            }

            // Negeer alleen het specifieke, bekende code-directorysegment.
            // Een echte uploads/tmp/cache-map verder in hetzelfde pad
            // blijft daardoor een zelfstandige risico-indicator.
            if ($allowSourceContext
                && $this->isMediaWikiSourceDirectory($prefix)
            ) {
                $hasSourceContext = true;
                continue;
            }

            if (in_array($segment, $uploadDirectories, true)) {
                return 'upload';
            }

            $hasRuntimeLocation = true;
        }

        if ($hasRuntimeLocation) {
            return 'runtime';
        }

        if ($hasSourceContext) {
            return 'source';
        }

        // Afwijkende opslaglocatie die expliciet door de inventaris is
        // geclassificeerd. Vertrouw niet alleen op losse mapnamen.
        return match (strtolower(trim($directoryCategory ?? ''))) {
            'images' => 'upload',
            'cache' => 'runtime',
            default => 'ordinary',
        };
    }

    /**
     * Alleen gerichte MediaWiki-broncodepaden, geen algemene whitelist
     * van includes/, tests/, vendor/ of extensions/.
     *
     * De vergelijking is verankerd aan het scanroot en aan de mapgrens.
     * De naam "uploads" (meervoud), images, tmp en temp wordt nergens
     * als broncode-uitzondering aangemerkt.
     */
    private function isMediaWikiSourceDirectory(string $directory): bool
    {
        if (in_array($directory, [
            'includes/upload',
            'includes/cache',
            'includes/settings/cache',
        ], true)) {
            return true;
        }

        return preg_match(
            '~^(?:'
            . 'extensions/[^/]+/includes/(?:upload|cache|settings/cache)'
            . '|tests/phpunit/(?:unit/|integration/)?includes/(?:upload|cache|settings/cache)'
            . '|extensions/[^/]+/tests/phpunit/(?:unit/|integration/)?(?:includes/)?(?:upload|cache|settings/cache)'
            . ')$~D',
            $directory
        ) === 1;
    }

    /**
     * Een risicolocatie is een aanwijzing, geen bewijs van malware.
     * Dezelfde padclassificatie wordt gebruikt door de PHP-analyzer,
     * de directe scan en de afzonderlijke analyseworker.
     */
    public function isRiskLocation(string $relativePath): bool
    {
        return in_array($this->classifyLocation($relativePath), [
            'upload',
            'runtime',
        ], true);
    }

    /**
     * Geeft contextinformatie terug voor rapportage.
     *
     * @return array{
     *     path_reduction: int,
     *     test_context: bool,
     *     risk_location: bool,
     *     safe_filename_context: bool
     * }
     */
    public function describe(
        string $relativePath,
        string $filename
    ): array {
        return [
            'path_reduction' =>
                $this->pathScoreReduction(
                    $relativePath
                ),

            'test_context' =>
                $this->isTestContext(
                    $relativePath
                ),

            'risk_location' =>
                $this->isRiskLocation(
                    $relativePath
                ),

            'safe_filename_context' =>
                $this->isSafeFilenameContext(
                    $relativePath,
                    $filename
                ),
        ];
    }

    private function normalizePath(
        string $path
    ): string {
        return strtolower(
            ltrim(
                str_replace(
                    '\\',
                    '/',
                    trim($path)
                ),
                '/'
            )
        );
    }
}