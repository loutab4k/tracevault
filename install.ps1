Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Repo = 'loutab4k/tracevault'
$BaseUrl = "https://github.com/$Repo"
$AllowedHosts = @(
    'github.com',
    'objects.githubusercontent.com',
    'release-assets.githubusercontent.com'
)
$MaxBinaryBytes = 256MB

function Fail {
    param([Parameter(Mandatory = $true)][string]$Message)
    [Console]::Error.WriteLine("tracevault install: $Message")
    exit 1
}

function Assert-SingleLineSafe {
    param(
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if ([string]::IsNullOrWhiteSpace($Value)) {
        Fail "$Label is empty"
    }
    if ($Value -match '[\x00-\x1F\x7F]') {
        Fail "$Label contains control characters or newlines"
    }
}

function Assert-ValidTag {
    param([Parameter(Mandatory = $true)][string]$Tag)
    Assert-SingleLineSafe -Value $Tag -Label 'release tag'
    if ($Tag.Length -gt 64) {
        Fail 'release tag exceeds 64 characters'
    }
    if ($Tag.Contains('..')) {
        Fail "release tag must not contain '..'"
    }
    if ($Tag -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$') {
        Fail 'invalid release tag format'
    }
}

function Test-ReservedDosName {
    param([Parameter(Mandatory = $true)][string]$Segment)
    $stem = ($Segment -split '\.')[0].ToUpperInvariant()
    if ($stem -in @('CON', 'PRN', 'AUX', 'NUL')) {
        return $true
    }
    return ($stem -match '^(COM|LPT)[1-9]$')
}

function Assert-NotReparsePoint {
    param(
        [Parameter(Mandatory = $true)][string]$LiteralPath,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if (Test-Path -LiteralPath $LiteralPath) {
        $attrs = [System.IO.File]::GetAttributes($LiteralPath)
        if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Fail "$Label must not be a symlink or junction"
        }
    }
}

function Resolve-InstallDir {
    param([Parameter(Mandatory = $true)][string]$Raw)
    Assert-SingleLineSafe -Value $Raw -Label 'install directory'
    if ($Raw -notmatch '^[A-Za-z]:[\\/]') {
        Fail 'install directory must be an absolute Windows drive path (for example C:\Users\you\.local\bin)'
    }
    if ($Raw.Substring(2).Contains(':')) {
        Fail 'install directory must not contain alternate data streams'
    }
    $normalized = $Raw.Replace('/', '\').TrimEnd('\')
    if ($normalized.Length -le 2 -or $normalized -match '^[A-Za-z]:$') {
        Fail 'install directory must not be a drive root'
    }
    $driveRoot = $normalized.Substring(0, 2) + '\'
    $tail = $normalized.Substring(3)
    $segments = $tail.Split('\')
    if ($segments.Length -eq 0) {
        Fail 'install directory must not be a drive root'
    }
    foreach ($seg in $segments) {
        if ([string]::IsNullOrEmpty($seg) -or $seg -eq '.' -or $seg -eq '..') {
            Fail "install directory must not contain empty, '.', or '..' segments"
        }
        if ($seg.EndsWith('.') -or $seg.EndsWith(' ')) {
            Fail 'install directory segment must not end with a dot or space'
        }
        if (Test-ReservedDosName -Segment $seg) {
            Fail 'install directory must not contain reserved Windows device names'
        }
    }
    if (-not (Test-Path -LiteralPath $driveRoot)) {
        Fail "install drive root does not exist: $driveRoot"
    }
    $cur = $driveRoot.TrimEnd('\')
    foreach ($seg in $segments) {
        $cur = "$cur\$seg"
        if (Test-Path -LiteralPath $cur) {
            $attrs = [System.IO.File]::GetAttributes($cur)
            if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Fail 'install directory or ancestor must not be a symlink or junction'
            }
            if (($attrs -band [System.IO.FileAttributes]::Directory) -eq 0) {
                Fail 'install directory path exists and is not a directory'
            }
        } else {
            [void][System.IO.Directory]::CreateDirectory($cur)
            $attrs = [System.IO.File]::GetAttributes($cur)
            if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or ($attrs -band [System.IO.FileAttributes]::Directory) -eq 0) {
                Fail 'install directory must be a real directory'
            }
        }
    }
    return $cur
}

function Get-WindowsTarget {
    $arch = $null
    try {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
        $arch = $env:PROCESSOR_ARCHITECTURE
    }
    if ($arch -in @('X64', 'AMD64')) {
        return 'x86_64-pc-windows-msvc'
    }
    Fail "unsupported platform: Windows $arch (published Windows binaries target x86_64-pc-windows-msvc)"
}

function Assert-AllowedHttpsUri {
    param([Parameter(Mandatory = $true)][Uri]$Uri)
    if ($Uri.Scheme -cne 'https') {
        Fail "refusing non-HTTPS URL: $($Uri.Scheme)"
    }
    if ($Uri.Host.ToLowerInvariant() -notin $AllowedHosts) {
        Fail "refusing download from unexpected host: $($Uri.Host)"
    }
}

function Get-HeaderLocation {
    param([AllowNull()]$Response)
    if ($null -eq $Response) {
        return $null
    }
    $code = 0
    if ($Response.PSObject.Properties['StatusCode']) {
        try { $code = [int]$Response.StatusCode } catch { $code = 0 }
    }
    if ($code -notin @(301, 302, 303, 307, 308)) {
        return $null
    }
    if (-not $Response.PSObject.Properties['Headers'] -or $null -eq $Response.Headers) {
        return $null
    }
    $headers = $Response.Headers
    if ($headers.PSObject.Properties['Location'] -and $null -ne $headers.Location) {
        if ($headers.Location.PSObject.Properties['OriginalString'] -and $null -ne $headers.Location.OriginalString) {
            return [string]$headers.Location.OriginalString
        }
        return [string]$headers.Location
    }
    $loc = $null
    try { $loc = $headers['Location'] } catch { $loc = $null }
    if ($loc -is [Array] -and $loc.Length -gt 0) {
        return [string]$loc[0]
    }
    if ($null -ne $loc -and -not [string]::IsNullOrEmpty([string]$loc)) {
        return [string]$loc
    }
    return $null
}

function Get-RedirectLocation {
    param([AllowNull()]$ResponseOrError)
    if ($null -eq $ResponseOrError) {
        return $null
    }
    if ($ResponseOrError -is [System.Management.Automation.ErrorRecord]) {
        $ex = $ResponseOrError.Exception
        if ($ex -is [System.Management.Automation.ActionPreferenceStopException] -and $null -ne $ex.ErrorRecord) {
            $loc = Get-RedirectLocation -ResponseOrError $ex.ErrorRecord
            if ($null -ne $loc) {
                return $loc
            }
        }
        if ($null -ne $ex -and $ex.PSObject.Properties['Response'] -and $null -ne $ex.Response) {
            $loc = Get-HeaderLocation -Response $ex.Response
            if ($null -ne $loc) {
                return $loc
            }
        }
        if ($ResponseOrError.PSObject.Properties['TargetObject'] -and $null -ne $ResponseOrError.TargetObject) {
            $loc = Get-HeaderLocation -Response $ResponseOrError.TargetObject
            if ($null -ne $loc) {
                return $loc
            }
        }
        return $null
    }
    return (Get-HeaderLocation -Response $ResponseOrError)
}

function Invoke-StrictHttps {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $false)][string]$OutFile,
        [Parameter(Mandatory = $true)][int]$TimeoutSec,
        [switch]$ResolveLatestTag
    )
    $current = [Uri]$Url
    Assert-AllowedHttpsUri -Uri $current
    for ($hop = 0; $hop -lt 5; $hop++) {
        $params = @{
            Uri                = $current.AbsoluteUri
            UseBasicParsing    = $true
            MaximumRedirection = 0
            TimeoutSec         = $TimeoutSec
            ErrorAction        = 'SilentlyContinue'
            ErrorVariable      = 'webErr'
        }
        if ($ResolveLatestTag) {
            $params['Method'] = 'Head'
        } elseif ($OutFile) {
            $params['OutFile'] = $OutFile
            $params['PassThru'] = $true
        }
        $webErr = $null
        $location = $null
        $response = $null
        try {
            $response = Invoke-WebRequest @params
            if ($null -ne $response) {
                $location = Get-RedirectLocation -ResponseOrError $response
            }
            if ($null -eq $location -and $null -ne $webErr) {
                foreach ($errItem in @($webErr)) {
                    $location = Get-RedirectLocation -ResponseOrError $errItem
                    if ($null -ne $location) {
                        break
                    }
                }
            }
        } catch {
            $location = Get-RedirectLocation -ResponseOrError $_
            if ($null -eq $location) {
                Fail "HTTPS request failed for $($current.AbsoluteUri): $($_.Exception.Message)"
            }
        }
        if ($null -ne $location) {
            if ($OutFile -and (Test-Path -LiteralPath $OutFile)) {
                Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
            }
            $next = $null
            if (-not [Uri]::TryCreate($current, $location, [ref]$next)) {
                Fail 'invalid redirect URL'
            }
            Assert-AllowedHttpsUri -Uri $next
            if ($ResolveLatestTag) {
                return $next.AbsoluteUri
            }
            $current = $next
            continue
        }
        if ($null -ne $webErr -and @($webErr).Count -gt 0) {
            $firstErr = @($webErr)[0]
            $msg = if ($null -ne $firstErr.Exception) { $firstErr.Exception.Message } else { [string]$firstErr }
            Fail "HTTPS request failed for $($current.AbsoluteUri): $msg"
        }
        if ($null -ne $response -and $response.PSObject.Properties['StatusCode']) {
            $statusCode = 0
            try { $statusCode = [int]$response.StatusCode } catch { $statusCode = 0 }
            if ($statusCode -lt 200 -or $statusCode -ge 300) {
                Fail "unexpected HTTP status $statusCode for $($current.AbsoluteUri)"
            }
        }
        if ($ResolveLatestTag) {
            Fail 'expected redirect from latest release endpoint'
        }
        return $current.AbsoluteUri
    }
    Fail 'too many HTTPS redirects'
}

function Get-Sha256Hex {
    param([Parameter(Mandatory = $true)][string]$LiteralPath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($LiteralPath)
    try {
        $bytes = $sha.ComputeHash($stream)
        return ([System.BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant())
    } finally {
        $stream.Dispose()
        $sha.Dispose()
    }
}

function Get-ExpectedSha256 {
    param(
        [Parameter(Mandatory = $true)][string]$SumsPath,
        [Parameter(Mandatory = $true)][string]$ArchiveName
    )
    $lines = [System.IO.File]::ReadAllLines($SumsPath)
    $found = $null
    $count = 0
    foreach ($raw in $lines) {
        $line = $raw.TrimEnd("`r")
        if ($line.Length -gt 66 -and $line.Substring(64, 2) -ceq '  ' -and $line.Substring(66) -ceq $ArchiveName) {
            $hash = $line.Substring(0, 64)
            if ($hash -cnotmatch '^[0-9a-f]{64}$') {
                Fail "invalid SHA-256 checksum entry for $ArchiveName"
            }
            $found = $hash
            $count++
        }
    }
    if ($count -ne 1 -or [string]::IsNullOrEmpty($found)) {
        Fail "checksum entry missing, invalid, or duplicated for $ArchiveName"
    }
    return $found
}

$proto = [System.Net.SecurityProtocolType]::Tls12
try {
    $tls13 = [System.Enum]::Parse([System.Net.SecurityProtocolType], 'Tls13')
    $proto = $proto -bor $tls13
} catch {
}
[System.Net.ServicePointManager]::SecurityProtocol = $proto

$verifyAttestation = if ([string]::IsNullOrEmpty($env:TRACEVAULT_VERIFY_ATTESTATION)) { '0' } else { $env:TRACEVAULT_VERIFY_ATTESTATION }
if ($verifyAttestation -notin @('0', '1')) {
    Fail "TRACEVAULT_VERIFY_ATTESTATION must be '0' or '1'"
}

$rawInstallDir = if (-not [string]::IsNullOrEmpty($env:TRACEVAULT_INSTALL_DIR)) {
    $env:TRACEVAULT_INSTALL_DIR
} elseif (-not [string]::IsNullOrEmpty($env:USERPROFILE)) {
    Join-Path $env:USERPROFILE '.local\bin'
} else {
    Fail 'USERPROFILE must be set when TRACEVAULT_INSTALL_DIR is unset'
}

$installDir = Resolve-InstallDir -Raw $rawInstallDir
$dest = Join-Path $installDir 'tracevault.exe'
if (Test-Path -LiteralPath $dest) {
    $destAttrs = [System.IO.File]::GetAttributes($dest)
    if (($destAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or ($destAttrs -band [System.IO.FileAttributes]::Directory) -ne 0) {
        Fail 'destination path must not be a symlink, junction, or directory'
    }
}

$target = Get-WindowsTarget

if (-not [string]::IsNullOrEmpty($env:TRACEVAULT_VERSION)) {
    $tag = $env:TRACEVAULT_VERSION
    Assert-ValidTag -Tag $tag
} else {
    $latestUrl = Invoke-StrictHttps -Url "$BaseUrl/releases/latest" -TimeoutSec 60 -ResolveLatestTag
    $prefix = "$BaseUrl/releases/tag/"
    if (-not $latestUrl.StartsWith($prefix, [System.StringComparison]::Ordinal)) {
        Fail 'unexpected latest release redirect URL'
    }
    $tag = $latestUrl.Substring($prefix.Length)
    Assert-ValidTag -Tag $tag
}

$archive = "tracevault-$tag-$target.zip"
$downloadBase = "$BaseUrl/releases/download/$tag"

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("tracevault-install-" + [Guid]::NewGuid().ToString('N'))
$stage = $null

try {
    [void][System.IO.Directory]::CreateDirectory($tmpDir)
    $archivePath = Join-Path $tmpDir $archive
    $sumsPath = Join-Path $tmpDir 'SHA256SUMS.txt'

    [void](Invoke-StrictHttps -Url "$downloadBase/$archive" -OutFile $archivePath -TimeoutSec 300)
    [void](Invoke-StrictHttps -Url "$downloadBase/SHA256SUMS.txt" -OutFile $sumsPath -TimeoutSec 60)

    if (-not (Test-Path -LiteralPath $archivePath) -or -not (Test-Path -LiteralPath $sumsPath)) {
        Fail 'downloaded release files are missing'
    }

    $expectedSha = Get-ExpectedSha256 -SumsPath $sumsPath -ArchiveName $archive
    $actualSha = Get-Sha256Hex -LiteralPath $archivePath
    if ($actualSha -cne $expectedSha) {
        Fail "SHA-256 checksum mismatch for $archive"
    }

    if ($verifyAttestation -eq '1') {
        $gh = @(Get-Command gh -CommandType Application -TotalCount 1 -ErrorAction SilentlyContinue)
        if ($gh.Length -eq 0 -or $null -eq $gh[0]) {
            Fail 'TRACEVAULT_VERIFY_ATTESTATION=1 requires gh CLI'
        }
        & $gh[0].Source attestation verify $archivePath --repo $Repo --signer-workflow "$Repo/.github/workflows/release.yml"
        if ($LASTEXITCODE -ne 0) {
            Fail 'GitHub build-provenance attestation verification failed'
        }
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($archivePath)
    try {
        $binEntry = $null
        $binCount = 0
        $licenseCount = 0
        foreach ($entry in $zip.Entries) {
            $mode = ($entry.ExternalAttributes -shr 16) -band 0xF000
            if ($mode -eq 0xA000) {
                Fail 'archive contains symlink entry'
            }
            if ($entry.FullName -ceq 'tracevault.exe') {
                $binEntry = $entry
                $binCount++
            } elseif ($entry.FullName -ceq 'LICENSE') {
                $licenseCount++
            } else {
                Fail 'archive contains unexpected or duplicate members'
            }
        }
        if ($binCount -ne 1 -or $licenseCount -gt 1 -or $null -eq $binEntry) {
            Fail 'archive contains unexpected or duplicate members'
        }
        if ($binEntry.Length -le 0 -or $binEntry.Length -gt $MaxBinaryBytes) {
            Fail 'extracted binary size is invalid or exceeds limit'
        }

        $stage = Join-Path $installDir ('.tracevault.tmp.' + [Guid]::NewGuid().ToString('N') + '.exe')
        $inStream = $binEntry.Open()
        try {
            $outStream = [System.IO.File]::Open($stage, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try {
                $buffer = New-Object byte[] 65536
                [int64]$total = 0
                while (($read = $inStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    $total += $read
                    if ($total -gt $MaxBinaryBytes) {
                        Fail 'extracted binary exceeded size cap'
                    }
                    $outStream.Write($buffer, 0, $read)
                }
                if ($total -le 0) {
                    Fail 'extracted binary is empty'
                }
            } finally {
                $outStream.Dispose()
            }
        } finally {
            $inStream.Dispose()
        }
    } finally {
        $zip.Dispose()
    }

    Assert-NotReparsePoint -LiteralPath $stage -Label 'staged binary'
    $verOutput = & $stage --version
    if ($LASTEXITCODE -ne 0) {
        Fail 'staged binary failed to execute --version'
    }
    $ver = (@($verOutput) -join "`n").Trim()
    $expectedVer = "tracevault $($tag.Substring(1))"
    if ($ver -cne $expectedVer) {
        Fail "binary version mismatch (expected '$expectedVer')"
    }

    if (Test-Path -LiteralPath $dest) {
        $destAttrs = [System.IO.File]::GetAttributes($dest)
        if (($destAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or ($destAttrs -band [System.IO.FileAttributes]::Directory) -ne 0) {
            Fail 'destination path changed to a symlink, junction, or directory'
        }
        [System.IO.File]::Replace($stage, $dest, [NullString]::Value)
    } else {
        [System.IO.File]::Move($stage, $dest)
    }
    $stage = $null

    Write-Output "Installed $ver to $dest"
    if ($verifyAttestation -ne '1') {
        Write-Output 'Tip: set TRACEVAULT_VERIFY_ATTESTATION=1 (requires gh) to also verify build provenance.'
    }
    $pathEntries = ($env:PATH -split ';') | ForEach-Object { $_.TrimEnd('\') }
    if ($installDir.TrimEnd('\') -notin $pathEntries) {
        Write-Output "Add $installDir to PATH to run tracevault directly."
    }
} finally {
    if ($stage -and (Test-Path -LiteralPath $stage)) {
        Remove-Item -LiteralPath $stage -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
