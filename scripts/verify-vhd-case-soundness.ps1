Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Creates temporary expandable FAT32 and exFAT VHDs via `diskpart`, verifies their
# filesystem types, runs the ignored Windows VHD case-folding soundness tests in
# `sumsync-model`, and always detaches and deletes the VHDs in `finally`.
#
# Intended for `windows-latest` CI and local elevated PowerShell runs. Normal
# non-admin `cargo test --workspace` runs never invoke this script.

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "scripts/verify-vhd-case-soundness.ps1 requires an elevated Administrator shell to create and mount VHDs."
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$baseTemp = [System.Environment]::GetEnvironmentVariable("RUNNER_TEMP")
if ([string]::IsNullOrWhiteSpace($baseTemp)) {
    $baseTemp = [System.IO.Path]::GetTempPath()
}

$runId = "{0}_{1}" -f $PID, [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$workDir = Join-Path $baseTemp "sumsync-vhd-soundness-$runId"
$createdVhds = New-Object System.Collections.Generic.List[string]

function Get-FreeDriveLetters {
    param([Parameter(Mandatory = $true)][int]$Count)

    $used = [System.IO.DriveInfo]::GetDrives() | ForEach-Object {
        $_.Name.Substring(0, 1).ToUpperInvariant()
    }
    $candidates = @('Z', 'Y', 'X', 'W', 'V', 'U', 'T', 'S', 'R', 'Q', 'P', 'O', 'N', 'M', 'L', 'K', 'J', 'I', 'H', 'G', 'F')
    $free = @($candidates | Where-Object { $used -notcontains $_ })
    if ($free.Count -lt $Count) {
        throw "Could not find $Count free drive letters for temporary FAT32/exFAT VHDs."
    }
    return $free[0..($Count - 1)]
}

function Invoke-DiskPart {
    param(
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [Parameter(Mandatory = $true)][string[]]$Commands,
        [switch]$IgnoreFailure
    )

    Set-Content -LiteralPath $ScriptPath -Encoding ASCII -Value $Commands
    & diskpart /s $ScriptPath
    if (-not $IgnoreFailure -and $LASTEXITCODE -ne 0) {
        throw "diskpart exited with code $LASTEXITCODE while running $ScriptPath"
    }
}

$prevFat32Root = [System.Environment]::GetEnvironmentVariable("SUMSYNC_FAT32_TEST_ROOT")
$prevExFatRoot = [System.Environment]::GetEnvironmentVariable("SUMSYNC_EXFAT_TEST_ROOT")

Push-Location $repoRoot
try {
    New-Item -ItemType Directory -Path $workDir -Force | Out-Null
    $letters = Get-FreeDriveLetters -Count 2

    $specs = @(
        @{
            Fs         = "FAT32"
            DiskpartFs = "fat32"
            Label      = "SUMFAT32"
            Letter     = $letters[0]
            EnvVar     = "SUMSYNC_FAT32_TEST_ROOT"
            FileName   = "sumsync-fat32.vhd"
        },
        @{
            Fs         = "exFAT"
            DiskpartFs = "exfat"
            Label      = "SUMEXFAT"
            Letter     = $letters[1]
            EnvVar     = "SUMSYNC_EXFAT_TEST_ROOT"
            FileName   = "sumsync-exfat.vhd"
        }
    )

    foreach ($spec in $specs) {
        $vhdPath = Join-Path $workDir $spec.FileName
        $scriptPath = Join-Path $workDir "$($spec.DiskpartFs)-attach.diskpart"
        $createdVhds.Add($vhdPath)

        Write-Host "==> Creating & mounting $($spec.Fs) VHD at $($spec.Letter):\ ($vhdPath)" -ForegroundColor Cyan
        Invoke-DiskPart -ScriptPath $scriptPath -Commands @(
            "create vdisk file=""$vhdPath"" maximum=128 type=expandable",
            "select vdisk file=""$vhdPath""",
            "attach vdisk",
            "convert mbr",
            "create partition primary",
            "format fs=$($spec.DiskpartFs) quick label=$($spec.Label)",
            "assign letter=$($spec.Letter)"
        )

        $mountRoot = "$($spec.Letter):\"
        $ready = $false
        for ($attempt = 0; $attempt -lt 20; $attempt++) {
            if (Test-Path -LiteralPath $mountRoot) {
                $ready = $true
                break
            }
            Start-Sleep -Milliseconds 250
        }
        if (-not $ready) {
            throw "Mounted $($spec.Fs) VHD root $mountRoot did not become accessible in time."
        }

        $vol = Get-Volume -DriveLetter $spec.Letter
        if ($vol.FileSystem -cne $spec.Fs) {
            throw "Expected $($spec.Letter): to report FileSystem '$($spec.Fs)', got '$($vol.FileSystem)'."
        }

        [System.Environment]::SetEnvironmentVariable($spec.EnvVar, $mountRoot, "Process")
    }

    Write-Host "==> Running Windows FAT32 & exFAT VHD case-folding soundness tests" -ForegroundColor Cyan
    & cargo test -p sumsync-model --locked --test windows_vhd_case_soundness -- --ignored --nocapture
    if ($LASTEXITCODE -ne 0) {
        throw "Windows VHD case-folding soundness tests failed with exit code $LASTEXITCODE."
    }

    Write-Host "==> Running Windows FAT32 & exFAT VHD LocalEndpoint integration tests" -ForegroundColor Cyan
    & cargo test -p sumsync-storage --locked --test local_endpoint windows_vhd_local_endpoint_fat32_and_exfat_contract -- --ignored --nocapture
    if ($LASTEXITCODE -ne 0) {
        throw "Windows VHD LocalEndpoint integration tests failed with exit code $LASTEXITCODE."
    }

    Write-Host "Windows FAT32 & exFAT VHD case-folding soundness checks passed." -ForegroundColor Green
} finally {
    Pop-Location

    [System.Environment]::SetEnvironmentVariable("SUMSYNC_FAT32_TEST_ROOT", $prevFat32Root, "Process")
    [System.Environment]::SetEnvironmentVariable("SUMSYNC_EXFAT_TEST_ROOT", $prevExFatRoot, "Process")

    foreach ($vhdPath in $createdVhds) {
        if (Test-Path -LiteralPath $vhdPath) {
            try {
                $detachScript = "$vhdPath.detach.diskpart"
                Write-Host "==> Detaching VHD $vhdPath" -ForegroundColor DarkGray
                Invoke-DiskPart -ScriptPath $detachScript -IgnoreFailure -Commands @(
                    "select vdisk file=""$vhdPath""",
                    "detach vdisk"
                )
            } catch {
                Write-Warning "Failed detaching VHD ${vhdPath}: $_"
            }

            for ($attempt = 0; $attempt -lt 5; $attempt++) {
                if (-not (Test-Path -LiteralPath $vhdPath)) {
                    break
                }
                Remove-Item -LiteralPath $vhdPath -Force -ErrorAction SilentlyContinue
                if (Test-Path -LiteralPath $vhdPath) {
                    Start-Sleep -Milliseconds 500
                }
            }
        }
    }

    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
