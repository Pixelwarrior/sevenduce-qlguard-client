param(
    [Parameter(Position=0)]
    [string]$TargetDir
)

$TargetDir = $TargetDir.Trim('"').TrimEnd('\')

if ($TargetDir -match '(?i)(.*baseq3)') {
    $baseq3 = $Matches[1]
} else {
    $baseq3 = Join-Path $TargetDir "baseq3"
}

if (-not (Test-Path $baseq3)) {
    Write-Warning "baseq3 directory not found: $baseq3"
    exit 0
}

$mutex = New-Object System.Threading.Mutex($false, "Global\IobinPk3Build")
$mutex.WaitOne() | Out-Null
try {
    $dlls = @(Get-ChildItem -Path $baseq3 -Filter "*.dll" -File)
    if ($dlls.Count -eq 0) {
        Write-Host "No DLLs found in $baseq3; skipping iobin pk3 creation"
        exit 0
    }

    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $repoRoot = (Resolve-Path (Join-Path $scriptDir "..\..")).Path
    $menuRoot = Join-Path $repoRoot "ui\qlguard"
    $menuFiles = @()
    if (Test-Path $menuRoot) {
        $menuFiles = @(Get-ChildItem -Path $menuRoot -Recurse -File)
    }

    $pk3Path = Join-Path $baseq3 "iobin.pk3"
    if (Test-Path $pk3Path) { Remove-Item $pk3Path -Force }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::Open($pk3Path, 'Create')
    try {
        foreach ($dll in $dlls) {
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip, $dll.FullName, $dll.Name,
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
        foreach ($menu in $menuFiles) {
            $relative = $menu.FullName.Substring($menuRoot.Length + 1).Replace('\', '/')
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip, $menu.FullName, "ui/qlguard/$relative",
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
    } finally {
        $zip.Dispose()
    }

    Write-Host "iobin.pk3 created with $($dlls.Count) DLL(s) and $($menuFiles.Count) QLGuard UI file(s)"
} finally {
    $mutex.ReleaseMutex()
}
