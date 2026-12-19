<#
.SYNOPSIS
    v2rayN 增强规则一键更新 / 备份 / 回滚脚本（PowerShell 5.1+）。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/update_v2rayn.ps1 -V2rayNDir "D:\v2rayN" -Mode template
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/update_v2rayn.ps1 -V2rayNDir "D:\v2rayN" -Mode offline-bundle -DryRun
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/update_v2rayn.ps1 -V2rayNDir "D:\v2rayN" -Rollback
#>
[CmdletBinding()]
param(
    [string]$V2rayNDir = "",
    [string]$Repo = "zhengwuji/V2rayn-rules",
    [ValidateSet("template", "offline-bundle")]
    [string]$Mode = "template",
    [switch]$IncludePersonal,
    [switch]$DryRun,
    [switch]$Rollback,
    [string]$BackupDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch {
    # 较新的 .NET 默认已启用 TLS 1.2，忽略旧系统设置失败。
}

$script:Repo = $Repo
$script:RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$script:UserAgent = "v2rayN-rules-updater"

function Write-Step {
    param([string]$Message)
    Write-Host "[v2rayn-update] $Message"
}

function Resolve-FullPath {
    param([string]$Path)
    return [System.IO.Path]::GetFullPath($Path)
}

function Get-FileSha256 {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Find-V2rayNDirectory {
    $candidates = New-Object System.Collections.Generic.List[string]
    if ($env:APPDATA) {
        $candidates.Add((Join-Path $env:APPDATA "v2rayN"))
    }
    if ($env:LOCALAPPDATA) {
        $candidates.Add((Join-Path $env:LOCALAPPDATA "v2rayN"))
        $candidates.Add((Join-Path $env:LOCALAPPDATA "Programs\v2rayN"))
    }
    if ($env:ProgramFiles) {
        $candidates.Add((Join-Path $env:ProgramFiles "v2rayN"))
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath (Join-Path $candidate "guiConfigs")) {
            return (Resolve-FullPath $candidate)
        }
        if (Test-Path -LiteralPath (Join-Path $candidate "v2rayN.exe")) {
            return (Resolve-FullPath $candidate)
        }
    }
    return $null
}

function Get-DefaultBackupRoot {
    if ($env:LOCALAPPDATA) {
        return (Join-Path $env:LOCALAPPDATA "v2rayN-rules-backups")
    }
    return (Join-Path $env:TEMP "v2rayN-rules-backups")
}

function New-Backup {
    param([string]$TargetDir, [string]$BackupRoot)
    if (-not (Test-Path -LiteralPath $BackupRoot)) {
        New-Item -ItemType Directory -Path $BackupRoot -Force | Out-Null
    }
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $dest = Join-Path $BackupRoot $stamp
    $counter = 1
    while (Test-Path -LiteralPath $dest) {
        $dest = Join-Path $BackupRoot ("{0}-{1}" -f $stamp, $counter)
        $counter += 1
    }
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    $guiConfigs = Join-Path $TargetDir "guiConfigs"
    $hadGuiConfigs = Test-Path -LiteralPath $guiConfigs
    if ($hadGuiConfigs) {
        Copy-Item -LiteralPath $guiConfigs -Destination (Join-Path $dest "guiConfigs") -Recurse -Force
    } else {
        Set-Content -LiteralPath (Join-Path $dest "NO_GUI_CONFIGS") -Value "backup had no guiConfigs" -Encoding UTF8
    }
    $info = [ordered]@{
        TargetDir = $TargetDir
        Repo = $script:Repo
        CreatedAt = (Get-Date).ToString("o")
        HadGuiConfigs = $hadGuiConfigs
    }
    $info | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $dest "backup-info.json") -Encoding UTF8
    return $dest
}

function Get-LatestBackup {
    param([string]$BackupRoot, [string]$TargetDir)
    if (-not (Test-Path -LiteralPath $BackupRoot)) {
        return $null
    }
    $dirs = @(Get-ChildItem -LiteralPath $BackupRoot -Directory | Sort-Object Name -Descending)
    foreach ($dir in $dirs) {
        $infoPath = Join-Path $dir.FullName "backup-info.json"
        if (Test-Path -LiteralPath $infoPath) {
            try {
                $info = Get-Content -LiteralPath $infoPath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($info.TargetDir) {
                    $backupTarget = Resolve-FullPath ([string]$info.TargetDir)
                    if ($backupTarget -ne $TargetDir) {
                        continue
                    }
                }
                return $dir
            } catch {
                continue
            }
        }
        if (Test-Path -LiteralPath (Join-Path $dir.FullName "guiConfigs")) {
            return $dir
        }
    }
    return $null
}

function Restore-Backup {
    param([string]$BackupPath, [string]$TargetDir)
    $guiConfigs = Join-Path $TargetDir "guiConfigs"
    $infoPath = Join-Path $BackupPath "backup-info.json"
    $hadGuiConfigs = $true
    if (Test-Path -LiteralPath $infoPath) {
        $info = Get-Content -LiteralPath $infoPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($info.PSObject.Properties.Name -contains "HadGuiConfigs") {
            $hadGuiConfigs = [bool]$info.HadGuiConfigs
        }
    }
    if ($hadGuiConfigs) {
        $source = Join-Path $BackupPath "guiConfigs"
        if (-not (Test-Path -LiteralPath $source)) {
            throw "备份中缺少 guiConfigs 目录: $source"
        }
        if (Test-Path -LiteralPath $guiConfigs) {
            Remove-Item -LiteralPath $guiConfigs -Recurse -Force
        }
        Copy-Item -LiteralPath $source -Destination $guiConfigs -Recurse -Force
    } elseif (Test-Path -LiteralPath $guiConfigs) {
        Remove-Item -LiteralPath $guiConfigs -Recurse -Force
    }
}

function Save-Url {
    param([string]$Uri, [string]$OutFile)
    Write-Step "下载: $Uri"
    $headers = @{ "User-Agent" = $script:UserAgent }
    try {
        Invoke-WebRequest -Uri $Uri -OutFile $OutFile -UseBasicParsing -Headers $headers
    } catch {
        throw "下载失败: $Uri -> $($_.Exception.Message)"
    }
}

function Get-TextBestEffort {
    param([string]$Uri)
    $headers = @{ "User-Agent" = $script:UserAgent }
    try {
        $response = Invoke-WebRequest -Uri $Uri -UseBasicParsing -Headers $headers
        return [string]$response.Content
    } catch {
        return $null
    }
}

function Get-ReleaseAsset {
    param([string]$RepoName, [string]$AssetName)
    $uri = "https://api.github.com/repos/$RepoName/releases/latest"
    $headers = @{
        "User-Agent" = $script:UserAgent
        "Accept" = "application/vnd.github+json"
    }
    Write-Step "查询最新 Release: $uri"
    $release = Invoke-RestMethod -Uri $uri -Headers $headers
    $asset = @($release.assets) | Where-Object { $_.name -eq $AssetName } | Select-Object -First 1
    if ($null -eq $asset) {
        throw "最新 Release 中没有资产: $AssetName"
    }
    return $asset
}

function ConvertTo-Sha256Hex {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) {
        return $null
    }
    $text = $Value.Trim().ToLowerInvariant()
    if ($text.StartsWith("sha256:")) {
        $text = $text.Substring(7)
    }
    $first = ($text -split "\s+")[0]
    if ($first -match "^[0-9a-f]{64}$") {
        return $first
    }
    return $null
}

function Get-ManifestSha256 {
    param([object]$Manifest, [string[]]$CandidateNames)
    if ($null -eq $Manifest) {
        return $null
    }
    $props = @($Manifest.PSObject.Properties.Name)
    foreach ($name in $CandidateNames) {
        $variants = @(
            $name,
            $name.Replace(".", "_"),
            $name.Replace("-", "_"),
            $name.Replace(".", "_").Replace("-", "_")
        )
        foreach ($variant in $variants) {
            foreach ($suffix in @("_sha256", "_sha256sum", "Sha256", "")) {
                $propName = $variant + $suffix
                if ($props -contains $propName) {
                    $hash = ConvertTo-Sha256Hex ([string]$Manifest.$propName)
                    if ($hash) {
                        return $hash
                    }
                }
            }
        }
    }
    if ($props -contains "assets") {
        foreach ($name in $CandidateNames) {
            if ($Manifest.assets.PSObject.Properties.Name -contains $name) {
                $hash = ConvertTo-Sha256Hex ([string]$Manifest.assets.$name)
                if ($hash) {
                    return $hash
                }
            }
        }
    }
    return $null
}

function Assert-DownloadSha256 {
    param([string]$Path, [string]$Expected, [string]$Label)
    $actual = Get-FileSha256 $Path
    if ($Expected) {
        if ($actual -ne $Expected.ToLowerInvariant()) {
            throw "SHA256 校验失败: $Label 期望 $Expected 实际 $actual"
        }
        Write-Step "SHA256 校验通过: $Label ($actual)"
    } else {
        Write-Step "未发布可对照的 SHA256，已记录 $Label 实际值: $actual"
    }
}

function Get-ExpectedShaFromSidecar {
    param([string]$AssetUrl)
    $text = Get-TextBestEffort ($AssetUrl + ".sha256")
    if ($null -eq $text) {
        return $null
    }
    return (ConvertTo-Sha256Hex $text)
}

function Assert-SafeZipEntries {
    param([string]$ZipPath, [string]$Destination)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $destFull = (Resolve-FullPath $Destination).TrimEnd([System.IO.Path]::DirectorySeparatorChar) + [System.IO.Path]::DirectorySeparatorChar
    $archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($entry in $archive.Entries) {
            $entryDest = Resolve-FullPath (Join-Path $destFull $entry.FullName)
            if (-not $entryDest.StartsWith($destFull, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "压缩包包含越界路径: $($entry.FullName)"
            }
        }
    } finally {
        $archive.Dispose()
    }
}

function Copy-JsonDirectory {
    param([string]$SourceDir, [string]$TargetGuiConfigs)
    $files = @(Get-ChildItem -LiteralPath $SourceDir -Filter "*.json" -File)
    if ($files.Count -eq 0) {
        throw "未找到 JSON 配置: $SourceDir"
    }
    if (-not (Test-Path -LiteralPath $TargetGuiConfigs)) {
        New-Item -ItemType Directory -Path $TargetGuiConfigs -Force | Out-Null
    }
    foreach ($file in $files) {
        Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $TargetGuiConfigs $file.Name) -Force
    }
    Write-Step "已复制 $($files.Count) 个 JSON 配置到 $TargetGuiConfigs"
}

function Install-TemplateMode {
    param([string]$TargetDir, [string]$RepoName)
    $guiConfigs = Join-Path $TargetDir "guiConfigs"
    $templateUrl = "https://raw.githubusercontent.com/$RepoName/main/v2rayN/template.json"
    $manifestUrl = "https://github.com/$RepoName/releases/latest/download/manifest.json"
    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("v2rayn-template-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
    try {
        $templatePath = Join-Path $tempDir "template.json"
        Save-Url $templateUrl $templatePath
        try {
            $parsed = Get-Content -LiteralPath $templatePath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($null -eq $parsed) {
                throw "template.json 内容为空"
            }
        } catch {
            throw "template.json 不是合法 JSON: $($_.Exception.Message)"
        }
        $manifest = $null
        $manifestText = Get-TextBestEffort $manifestUrl
        if ($manifestText) {
            try {
                $manifest = $manifestText | ConvertFrom-Json
            } catch {
                $manifest = $null
            }
        }
        $expected = Get-ManifestSha256 $manifest @(
            "template.json", "template_json", "template", "v2rayN/template.json"
        )
        if (-not $expected) {
            $expected = Get-ExpectedShaFromSidecar $templateUrl
        }
        Assert-DownloadSha256 $templatePath $expected "template.json"
        if (-not (Test-Path -LiteralPath $guiConfigs)) {
            New-Item -ItemType Directory -Path $guiConfigs -Force | Out-Null
        }
        Copy-Item -LiteralPath $templatePath -Destination (Join-Path $guiConfigs "template.json") -Force
        Write-Step "已更新: $(Join-Path $guiConfigs 'template.json')"
    } finally {
        if (Test-Path -LiteralPath $tempDir) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force
        }
    }
}

function Install-OfflineBundleMode {
    param([string]$TargetDir, [string]$RepoName)
    $assetName = "v2rayN-offline-bundle.zip"
    $manifestUrl = "https://github.com/$RepoName/releases/latest/download/manifest.json"
    $asset = Get-ReleaseAsset $RepoName $assetName
    $assetUrl = [string]$asset.browser_download_url
    if ([string]::IsNullOrWhiteSpace($assetUrl)) {
        throw "Release 资产缺少下载地址: $assetName"
    }
    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("v2rayn-bundle-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
    try {
        $zipPath = Join-Path $tempDir $assetName
        $manifest = $null
        $manifestText = Get-TextBestEffort $manifestUrl
        if ($manifestText) {
            try {
                $manifest = $manifestText | ConvertFrom-Json
            } catch {
                $manifest = $null
            }
        }
        $expected = $null
        if ($asset.PSObject.Properties.Name -contains "digest") {
            $expected = ConvertTo-Sha256Hex ([string]$asset.digest)
        }
        if (-not $expected) {
            $expected = Get-ManifestSha256 $manifest @(
                $assetName, "offline-bundle.zip", "offline_bundle", "v2rayN-offline-bundle"
            )
        }
        if (-not $expected) {
            $expected = Get-ExpectedShaFromSidecar $assetUrl
        }
        Save-Url $assetUrl $zipPath
        Assert-DownloadSha256 $zipPath $expected $assetName

        $extractDir = Join-Path $tempDir "extracted"
        New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
        Assert-SafeZipEntries $zipPath $extractDir
        Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force
        $jsonDirs = @(
            Get-ChildItem -LiteralPath $extractDir -Recurse -Directory |
                Where-Object {
                    $_.Name -eq "v2rayN" -and
                    @(Get-ChildItem -LiteralPath $_.FullName -Filter "*.json" -File).Count -gt 0
                }
        )
        if ($jsonDirs.Count -eq 0) {
            throw "离线包中未找到 v2rayN JSON 目录"
        }
        $jsonDir = $jsonDirs[0].FullName
        Copy-JsonDirectory $jsonDir (Join-Path $TargetDir "guiConfigs")

        $bundleRoot = Split-Path -Path $jsonDir -Parent
        $binSource = Join-Path $bundleRoot "bin"
        if (Test-Path -LiteralPath $binSource) {
            $binTarget = Join-Path $TargetDir "bin"
            if (-not (Test-Path -LiteralPath $binTarget)) {
                New-Item -ItemType Directory -Path $binTarget -Force | Out-Null
            }
            foreach ($dataName in @("geoip.dat", "geosite.dat")) {
                $sourceFile = Join-Path $binSource $dataName
                if (Test-Path -LiteralPath $sourceFile) {
                    Copy-Item -LiteralPath $sourceFile -Destination (Join-Path $binTarget $dataName) -Force
                    Write-Step "已更新: $(Join-Path $binTarget $dataName)"
                }
            }
            $srsSource = Join-Path $binSource "srss"
            if (Test-Path -LiteralPath $srsSource) {
                $srsTarget = Join-Path $binTarget "srss"
                if (-not (Test-Path -LiteralPath $srsTarget)) {
                    New-Item -ItemType Directory -Path $srsTarget -Force | Out-Null
                }
                $srsFiles = @(Get-ChildItem -LiteralPath $srsSource -Filter "*.srs" -File)
                foreach ($srs in $srsFiles) {
                    Copy-Item -LiteralPath $srs.FullName -Destination (Join-Path $srsTarget $srs.Name) -Force
                }
                Write-Step "已更新 $($srsFiles.Count) 个 .srs 文件到 $srsTarget"
            }
        }
    } finally {
        if (Test-Path -LiteralPath $tempDir) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force
        }
    }
}

function Invoke-PersonalOverlay {
    param([string]$RepoRoot)
    $buildScript = Join-Path $RepoRoot "scripts\build_routing.py"
    if (-not (Test-Path -LiteralPath $buildScript)) {
        throw "未找到 build_routing.py: $buildScript"
    }
    $python = Get-Command python -ErrorAction SilentlyContinue
    if ($null -eq $python) {
        throw "PATH 中未找到 python，无法叠加个人规则层"
    }
    Write-Step "叠加个人规则层: python `"$buildScript`" --include-personal"
    & $python.Source $buildScript --include-personal
    if ($LASTEXITCODE -ne 0) {
        throw "build_routing.py --include-personal 退出码 $LASTEXITCODE"
    }
}

function Copy-PersonalConfigs {
    param([string]$RepoRoot, [string]$TargetDir)
    $sourceDir = Join-Path $RepoRoot "v2rayN"
    Copy-JsonDirectory $sourceDir (Join-Path $TargetDir "guiConfigs")
}

# ------------------------------ 主流程 ------------------------------
if ([string]::IsNullOrWhiteSpace($V2rayNDir)) {
    $detected = Find-V2rayNDirectory
    if ($null -eq $detected) {
        throw "未自动检测到 v2rayN 目录，请用 -V2rayNDir 指定（包含 guiConfigs 或 v2rayN.exe）"
    }
    $V2rayNDir = $detected
}
$TargetDir = Resolve-FullPath $V2rayNDir
if (-not (Test-Path -LiteralPath $TargetDir -PathType Container)) {
    throw "v2rayN 目录不存在: $TargetDir"
}
if ([string]::IsNullOrWhiteSpace($BackupDir)) {
    $BackupRoot = Resolve-FullPath (Get-DefaultBackupRoot)
} else {
    $BackupRoot = Resolve-FullPath $BackupDir
}

Write-Step "目标目录: $TargetDir"
Write-Step "备份目录: $BackupRoot"
Write-Step "仓库: $Repo / 模式: $Mode / DryRun: $($DryRun.IsPresent) / 回滚: $($Rollback.IsPresent)"

if ($Rollback) {
    $latest = Get-LatestBackup $BackupRoot $TargetDir
    if ($null -eq $latest) {
        throw "未找到可用于回滚的备份: $BackupRoot"
    }
    if ($DryRun) {
        Write-Step "[DryRun] 将从最近备份恢复 guiConfigs: $($latest.FullName)"
        Write-Step "[DryRun] 不修改目标目录。"
        exit 0
    }
    Restore-Backup $latest.FullName $TargetDir
    Write-Step "回滚完成: $($latest.FullName) -> $TargetDir"
    exit 0
}

if ($DryRun) {
    $templateUrl = "https://raw.githubusercontent.com/$Repo/main/v2rayN/template.json"
    $bundleUrl = "https://github.com/$Repo/releases/latest/download/v2rayN-offline-bundle.zip"
    $manifestUrl = "https://github.com/$Repo/releases/latest/download/manifest.json"
    if ($Mode -eq "template") {
        Write-Step "[DryRun] 将下载: $templateUrl"
        Write-Step "[DryRun] SHA256 对照路径: $manifestUrl 与 $templateUrl.sha256（若发布）"
        Write-Step "[DryRun] 将写入: $(Join-Path $TargetDir 'guiConfigs\template.json')"
    } else {
        Write-Step "[DryRun] 将查询 Release API 资产并下载: $bundleUrl"
        Write-Step "[DryRun] SHA256 对照路径: $manifestUrl、资产 digest 与 $bundleUrl.sha256（若发布）"
        Write-Step "[DryRun] 将解压并更新 guiConfigs、bin\geoip.dat、bin\geosite.dat、bin\srss\*.srs"
    }
    Write-Step "[DryRun] 将先备份 guiConfigs 到: $BackupRoot\<时间戳>\guiConfigs"
    if ($IncludePersonal) {
        $buildScript = Join-Path $script:RepoRoot "scripts\build_routing.py"
        Write-Step "[DryRun] 将执行: python `"$buildScript`" --include-personal"
        Write-Step "[DryRun] 然后将仓库 v2rayN\*.json 覆盖到目标 guiConfigs"
    }
    Write-Step "[DryRun] 仅打印计划与校验路径，不访问网络、不创建目录、不修改目标目录。"
    exit 0
}

$backupPath = New-Backup -TargetDir $TargetDir -BackupRoot $BackupRoot
Write-Step "已备份 guiConfigs: $backupPath"
try {
    if ($Mode -eq "template") {
        Install-TemplateMode -TargetDir $TargetDir -RepoName $Repo
    } else {
        Install-OfflineBundleMode -TargetDir $TargetDir -RepoName $Repo
    }
    if ($IncludePersonal) {
        Invoke-PersonalOverlay -RepoRoot $script:RepoRoot
        Copy-PersonalConfigs -RepoRoot $script:RepoRoot -TargetDir $TargetDir
    }
    Write-Step "更新完成。回滚命令: powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -V2rayNDir `"$TargetDir`" -BackupDir `"$BackupRoot`" -Rollback"
} catch {
    Write-Step "更新失败: $($_.Exception.Message)"
    Write-Step "可执行回滚恢复: powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -V2rayNDir `"$TargetDir`" -BackupDir `"$BackupRoot`" -Rollback"
    throw
}
