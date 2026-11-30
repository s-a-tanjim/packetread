# Install the latest Packetread x64 release from Windows PowerShell or PowerShell 7.
$ErrorActionPreference = 'Stop'
$arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($env:OS -ne 'Windows_NT' -or $arch -ne 'AMD64') {
    throw 'The Packetread MSI requires x64 Windows.'
}

$downloads = 'https://github.com/s-a-tanjim/packetread/releases/latest/download'
$work = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid()))
try {
    $sums = Join-Path $work.FullName 'SHA256SUMS'
    Invoke-WebRequest -UseBasicParsing -Uri "$downloads/SHA256SUMS" -OutFile $sums
    $pattern = '^(?<hash>[0-9a-fA-F]{64})  (?<name>packetread-(?<version>\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?)-x86_64-pc-windows-msvc\.msi)$'
    $entry = @(Select-String -LiteralPath $sums -Pattern $pattern)
    if ($entry.Count -ne 1) { throw 'Expected one Windows x64 MSI in the latest release checksums.' }

    $groups = $entry[0].Matches[0].Groups
    $name = $groups['name'].Value
    $version = $groups['version'].Value
    # ProgramW6432 also points to the native install from a 32-bit PowerShell.
    $programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    $bin = Join-Path $programFiles 'Packetread'
    $app = Join-Path $bin 'packetread.exe'
    if (Test-Path -LiteralPath $app -PathType Leaf) {
        try { $installed = & $app --version } catch { $installed = '' }
        if ($installed -cmatch '^packetread (\d+\.\d+\.\d+)(?:[-+].*)?$') {
            $currentCore = [version]$Matches[1]
            $releaseCore = [version](($version -split '[-+]', 2)[0])
            if ($currentCore -gt $releaseCore) {
                Write-Host "Installed $installed is newer than release $version."
                return
            }
            if ($installed -ceq "packetread $version" -and (Test-Path -LiteralPath (Join-Path $bin 'packetread-capture.exe') -PathType Leaf)) {
                Write-Host "Packetread $version is already up to date."
                return
            }
            Write-Host "Updating $installed to $version."
        }
    }
    $msi = Join-Path $work.FullName $name
    Invoke-WebRequest -UseBasicParsing -Uri "$downloads/$name" -OutFile $msi
    if ((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash -ne $groups['hash'].Value) {
        throw "SHA-256 mismatch for $name"
    }

    $installer = Join-Path $env:SystemRoot 'System32\msiexec.exe'
    $process = Start-Process $installer -Verb RunAs -ArgumentList "/i `"$msi`" /passive /norestart" -Wait -PassThru
    if ($process.ExitCode -eq 3010) {
        Write-Host 'Packetread installed. Windows requests a restart.'
    } elseif ($process.ExitCode -ne 0) {
        throw "Windows Installer exited with code $($process.ExitCode)."
    } else {
        Write-Host 'Installed. Open a new terminal and run packetread --version.'
    }
} finally {
    Remove-Item -LiteralPath $work.FullName -Recurse -Force
}
