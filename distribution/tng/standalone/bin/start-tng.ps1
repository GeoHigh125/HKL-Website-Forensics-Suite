[CmdletBinding()]
param(
    [ValidateRange(1024,65535)][int]$Port = 8081,
    [switch]$CheckOnly,
    [switch]$NoBrowser
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$server = $null
$http = $null
$handler = $null
$listener = $null
$exitCode = 0

function Resolve-Php {
    if ($env:HKL_PHP_BINARY) {
        $p = $env:HKL_PHP_BINARY.Trim()
        if ([IO.Path]::GetExtension($p) -ine '.exe' -or !(Test-Path -LiteralPath $p -PathType Leaf)) {
            throw 'HKL_PHP_BINARY must point to an existing php.exe.'
        }
        return (Get-Item -LiteralPath $p).FullName
    }

    $direct = Get-Command php.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($direct) { return $direct.Source }

    # Herd often exposes php.bat, not php.exe. Ask that trusted local PATH
    # command for PHP_BINARY, then run only the resolved executable.
    $wrapper = Get-Command php -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($wrapper) {
        $lines = @(& $wrapper.Source '-r' 'echo PHP_BINARY;')
        if ($LASTEXITCODE -eq 0 -and $lines.Count -eq 1) {
            $p = ([string]$lines[0]).Trim()
            if ([IO.Path]::GetExtension($p) -ieq '.exe' -and (Test-Path -LiteralPath $p -PathType Leaf)) {
                return (Get-Item -LiteralPath $p).FullName
            }
        }
    }
    throw 'PHP 8.1+ CLI not found. Install PHP or set HKL_PHP_BINARY to php.exe.'
}

try {
    $php = Resolve-Php
    Write-Host "PHP: $php"
    # Validate the resolved native executable and the isolated package.
    & $php '-d' 'auto_prepend_file=' '-d' 'auto_append_file=' '-f' (Join-Path $root 'bin\standalone-check.php')
    if ($LASTEXITCODE -ne 0) { throw 'PHP / scanner preflight failed.' }
    if ($CheckOnly) {
        Write-Host 'Preflight OK. No server started.'
        exit 0
    }

    # Check before launching. The health challenge below also protects against
    # a competing service taking the port between check and launch.
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $Port)
    $listener.ExclusiveAddressUse = $true
    try { $listener.Start() }
    catch { throw "Local port $Port is busy. Try -Port 8082." }
    finally { $listener.Stop(); $listener = $null }

    $token = [Guid]::NewGuid().ToString('N')
    $previousToken = $env:HKL_TNG_START_TOKEN
    try {
        $env:HKL_TNG_START_TOKEN = $token
        $server = Start-Process -FilePath $php -WorkingDirectory $root -ArgumentList @(
            '-d','memory_limit=128M','-d','auto_prepend_file=','-d','auto_append_file=',
            '-d','display_errors=0','-S',"127.0.0.1:$Port",'-t','public','bin/standalone-router.php'
        ) -PassThru -NoNewWindow
    } finally {
        if ($null -eq $previousToken) { Remove-Item Env:\HKL_TNG_START_TOKEN -ErrorAction SilentlyContinue }
        else { $env:HKL_TNG_START_TOKEN = $previousToken }
    }

    Add-Type -AssemblyName System.Net.Http
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $handler.AllowAutoRedirect = $false
    $http = [Net.Http.HttpClient]::new($handler)
    $http.Timeout = [TimeSpan]::FromSeconds(1)
    $url = "http://127.0.0.1:$Port"
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        if ($server.HasExited) { throw 'Local PHP server exited before becoming ready.' }
        try {
            $reply = $http.GetStringAsync("$url/health").GetAwaiter().GetResult()
            if ($reply -ceq $token -and !$server.HasExited) { $ready = $true; break }
        } catch { }
        Start-Sleep -Milliseconds 250
    }
    if (!$ready) { throw 'Could not verify the newly started local scanner.' }

    Write-Host "HKL TNG Forensics Scanner: $url"
    if (!$NoBrowser) {
        try { Start-Process $url }
        catch { Write-Warning "Open $url manually in your browser." }
    }
    Write-Host 'Pause any running scan in the dashboard before stopping.'
    Write-Host 'Press Ctrl+C here to stop the local server, or Enter in this console.'
    while (!$server.HasExited) {
        try {
            if ([Console]::KeyAvailable -and [Console]::ReadKey($true).Key -eq [ConsoleKey]::Enter) { break }
        } catch { }
        Start-Sleep -Milliseconds 250
    }
    if ($server.HasExited -and $server.ExitCode -ne 0) { throw 'Local PHP server stopped unexpectedly.' }
} catch {
    Write-Host ("ERROR: " + $_.Exception.Message) -ForegroundColor Red
    $exitCode = 1
} finally {
    if ($http) { $http.Dispose() }
    if ($handler) { $handler.Dispose() }
    if ($listener) { $listener.Stop() }
    # Stop only the specific process created by this invocation.
    if ($server) {
        try { if (!$server.HasExited) { $server.Kill(); [void]$server.WaitForExit(3000) } }
        catch { Write-Warning 'Check the local PHP process if the server is still running.' }
        $server.Dispose()
    }
}
exit $exitCode
