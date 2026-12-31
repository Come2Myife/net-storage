@echo off
chcp 65001 >nul
set "SCRIPT_PATH=%~f0"
set "SCRIPT_ARGS=%*"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$code = [System.IO.File]::ReadAllText($env:SCRIPT_PATH, [System.Text.Encoding]::UTF8); $marker = '#__PS_' + 'START__'; $idx = $code.IndexOf($marker); if ($idx -lt 0) { Write-Error 'Script marker not found.'; exit 1 }; $sb = [scriptblock]::Create($code.Substring($idx)); & $sb"
exit /b %ERRORLEVEL%

#__PS_START__
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
try { [Console]::InputEncoding = [System.Text.Encoding]::UTF8 } catch {}
$OutputEncoding = [System.Text.Encoding]::UTF8

# ==============================================================================
# 一键安全远程连接 · 数据互通版
#   Tailscale WireGuard 加密组网 + SMB3 共享加密 + 独立非管理员共享账号
#   在原有 RDP 一键远程基础上增加：把对方目录挂载为本地盘符，资源管理器直接拖放文件
#
#   两台 Windows 电脑放置同一个脚本即可：
#     - 首次使用：配置本机共享目录 -> 生成配对码 -> 在另一台粘贴配对码
#     - 之后双击：自动挂载对方共享盘并打开资源管理器；按 R 可同时打开远程桌面
#
#   命令行模式：
#     --check        只读环境自检
#     --selftest     内置纯函数自测
#     --setup-rdp    仅初始化 RDP 高清/安全配置（内部使用，自动提权）
#     --setup-share  仅配置本机共享目录（内部使用，自动提权）
# ==============================================================================

$AppName        = 'WinRDPAutoConnectPlus'
$DataDir        = Join-Path $env:LOCALAPPDATA $AppName
$ConfigPath     = Join-Path $DataDir 'config.json'
$RdpDir         = Join-Path $DataDir 'profiles'
$HostDir        = Join-Path $env:ProgramData $AppName
$HostConfigPath = Join-Path $HostDir 'host.json'
$SetupReqDir    = Join-Path $env:TEMP $AppName
$SetupReqPath   = Join-Path $SetupReqDir 'setup-request.json'
$SetupResPath   = Join-Path $SetupReqDir 'setup-result.json'
$ShareName      = 'TailShare'
$ShareUser      = 'TailShare'
$ShareFirewallRule = 'TailShare-SMB-Tailscale'
$ScriptPath     = if ($env:SCRIPT_PATH) { $env:SCRIPT_PATH } else { $PSCommandPath }
$RawArgs        = if ($env:SCRIPT_ARGS) { ([string]$env:SCRIPT_ARGS).Trim() } else { '' }
$script:SelfTestFailures = 0

Add-Type -AssemblyName System.Security

# ------------------------------ 基础输出与系统信息 ------------------------------

function Ensure-DataDirs {
    if (-not (Test-Path -LiteralPath $DataDir)) { New-Item -ItemType Directory -Path $DataDir -Force | Out-Null }
    if (-not (Test-Path -LiteralPath $RdpDir))  { New-Item -ItemType Directory -Path $RdpDir  -Force | Out-Null }
}

function Write-Title([string]$Text) {
    Write-Host ''
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host "  $Text" -ForegroundColor Cyan
    Write-Host '============================================================' -ForegroundColor Cyan
}

function Write-Ok([string]$Text)   { Write-Host "[完成] $Text" -ForegroundColor Green }
function Write-Info([string]$Text) { Write-Host "[信息] $Text" -ForegroundColor White }
function Write-Warn([string]$Text) { Write-Host "[提示] $Text" -ForegroundColor Yellow }
function Write-Err([string]$Text)  { Write-Host "[错误] $Text" -ForegroundColor Red }

function Read-Trimmed([string]$Prompt) {
    $raw = Read-Host $Prompt
    if ($null -eq $raw) { return $null }
    return ([string]$raw).Trim()
}

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-WindowsEditionInfo {
    $reg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $editionId = [string]$reg.EditionID
    $build = [int]$reg.CurrentBuildNumber
    $displayVer = [string]$reg.DisplayVersion
    $osPrefix = if ($build -ge 22000) { 'Windows 11' } else { 'Windows 10' }
    $supportsRdpHost = $editionId -match '^(Professional|Enterprise|Education|Server)'
    return [PSCustomObject]@{
        OSPrefix        = $osPrefix
        EditionID       = $editionId
        DisplayVersion  = $displayVer
        Build           = $build
        SupportsRdpHost = $supportsRdpHost
        ComputerName    = $env:COMPUTERNAME
    }
}

function Get-TailscaleExe {
    $cmd = Get-Command 'tailscale.exe' -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidates = @(
        'C:\Program Files\Tailscale\tailscale.exe',
        'C:\Program Files (x86)\Tailscale\tailscale.exe'
    )
    foreach ($p in $candidates) {
        if (Test-Path -LiteralPath $p) { return $p }
    }
    return $null
}

function Get-TailscaleStatus {
    $tsExe = Get-TailscaleExe
    if (-not $tsExe) { return $null }
    try {
        $raw = & $tsExe status --json 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $raw) { return $null }
        $text = ($raw | Out-String)
        if ([string]::IsNullOrWhiteSpace($text)) { return $null }
        return ($text | ConvertFrom-Json)
    } catch {
        return $null
    }
}

function Get-TailscaleSelfIPv4($Status) {
    if (-not $Status -or -not $Status.Self -or -not $Status.Self.TailscaleIPs) { return '' }
    foreach ($addr in @($Status.Self.TailscaleIPs)) {
        if ([string]$addr -match '^\d{1,3}(\.\d{1,3}){3}$') { return [string]$addr }
    }
    return ''
}

function Get-TailscalePeers {
    $st = Get-TailscaleStatus
    if (-not $st -or $st.BackendState -ne 'Running' -or -not $st.Peer) { return @() }
    $list = @()
    foreach ($prop in $st.Peer.PSObject.Properties) {
        $p = $prop.Value
        if (-not $p -or -not $p.HostName) { continue }
        $ip = ''
        if ($p.TailscaleIPs) {
            foreach ($addr in @($p.TailscaleIPs)) {
                if ([string]$addr -match '^\d{1,3}(\.\d{1,3}){3}$') { $ip = [string]$addr; break }
            }
        }
        if (-not $ip) { continue }
        $list += [PSCustomObject]@{
            HostName = [string]$p.HostName
            DNSName  = ([string]$p.DNSName).TrimEnd('.')
            IP       = $ip
            OS       = [string]$p.OS
            Online   = [bool]$p.Online
            LastSeen = $p.LastSeen
        }
    }
    return @($list | Sort-Object @{Expression={ -not ($_.Online) }}, @{Expression={ -not ($_.OS -eq 'windows') }}, HostName)
}

function Find-LivePeer {
    param([string]$PeerHostName = '', [string]$DNSName = '', [string]$IP = '')
    $peers = @(Get-TailscalePeers)
    $cleanDns = if ($DNSName) { $DNSName.TrimEnd('.').ToLowerInvariant() } else { '' }
    foreach ($p in $peers) {
        if ($cleanDns -and $p.DNSName.ToLowerInvariant() -eq $cleanDns) { return $p }
    }
    foreach ($p in $peers) {
        if ($PeerHostName -and $p.HostName -ieq $PeerHostName) { return $p }
    }
    foreach ($p in $peers) {
        if ($IP -and $p.IP -eq $IP) { return $p }
    }
    return $null
}

# ------------------------------ 客户端配置 (DPAPI 保护) ------------------------------

function New-DefaultConfig {
    $rdpTarget = [PSCustomObject]@{ TargetHost = ''; DisplayName = ''; Username = '' }
    $oldConfigPath = Join-Path $env:LOCALAPPDATA 'WinRDPAutoConnect\config.json'
    if (Test-Path -LiteralPath $oldConfigPath) {
        try {
            $oldText = [System.IO.File]::ReadAllText($oldConfigPath, [System.Text.Encoding]::UTF8)
            $old = $oldText | ConvertFrom-Json
            if ($old -and $old.TargetHost) {
                $rdpTarget = [PSCustomObject]@{
                    TargetHost  = [string]$old.TargetHost
                    DisplayName = [string]$old.DisplayName
                    Username    = [string]$old.Username
                }
            }
        } catch { }
    }
    return [PSCustomObject]@{
        Version     = 1
        DefaultPeer = ''
        Peers       = @()
        RdpTarget   = $rdpTarget
    }
}

function Load-Config {
    if (Test-Path -LiteralPath $ConfigPath) {
        try {
            $text = [System.IO.File]::ReadAllText($ConfigPath, [System.Text.Encoding]::UTF8)
            $cfg = $text | ConvertFrom-Json
            if (-not ($cfg.PSObject.Properties.Name -contains 'Peers')) {
                $cfg | Add-Member -NotePropertyName Peers -NotePropertyValue @()
            }
            if ($null -eq $cfg.Peers) { $cfg.Peers = @() } else { $cfg.Peers = @($cfg.Peers) }
            if (-not ($cfg.PSObject.Properties.Name -contains 'DefaultPeer')) {
                $cfg | Add-Member -NotePropertyName DefaultPeer -NotePropertyValue ''
            }
            if (-not ($cfg.PSObject.Properties.Name -contains 'RdpTarget') -or $null -eq $cfg.RdpTarget) {
                $rdpTarget = [PSCustomObject]@{ TargetHost = ''; DisplayName = ''; Username = '' }
                if ($cfg.PSObject.Properties.Name -contains 'RdpTarget') { $cfg.RdpTarget = $rdpTarget }
                else { $cfg | Add-Member -NotePropertyName RdpTarget -NotePropertyValue $rdpTarget }
            }
            return $cfg
        } catch { }
    }
    return (New-DefaultConfig)
}

function Save-Config($Cfg) {
    Ensure-DataDirs
    $Cfg.Peers = @($Cfg.Peers)
    $json = $Cfg | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($ConfigPath, $json, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-PeerEntry($Cfg, [string]$Name) {
    if ([string]::IsNullOrWhiteSpace($Name)) { return $null }
    foreach ($p in @($Cfg.Peers)) {
        if ($null -eq $p) { continue }
        if (([string]$p.HostName) -ieq $Name) { return $p }
        if (([string]$p.DNSName) -and ([string]$p.DNSName) -ieq $Name) { return $p }
        if (([string]$p.IP) -and ([string]$p.IP) -eq $Name) { return $p }
    }
    return $null
}

function Get-PeerEntryByLive($Cfg, $LivePeer) {
    if (-not $LivePeer) { return $null }
    $entry = Get-PeerEntry $Cfg $LivePeer.HostName
    if (-not $entry) { $entry = Get-PeerEntry $Cfg $LivePeer.DNSName }
    if (-not $entry) { $entry = Get-PeerEntry $Cfg $LivePeer.IP }
    return $entry
}

function Upsert-PeerEntry($Cfg, $Entry) {
    $list = @($Cfg.Peers)
    $idx = -1
    for ($i = 0; $i -lt $list.Count; $i++) {
        $p = $list[$i]
        if ($null -eq $p) { continue }
        if (([string]$p.HostName) -ieq ([string]$Entry.HostName) -or (([string]$p.DNSName) -and ([string]$p.DNSName) -ieq ([string]$Entry.DNSName))) {
            $idx = $i
            break
        }
    }
    if ($idx -ge 0) {
        $old = $list[$idx]
        if ([string]::IsNullOrWhiteSpace([string]$Entry.DriveLetter) -and $old.DriveLetter) {
            $Entry.DriveLetter = [string]$old.DriveLetter
        }
        if ([string]::IsNullOrWhiteSpace([string]$Entry.PairedAt) -and $old.PairedAt) {
            $Entry.PairedAt = [string]$old.PairedAt
        }
        $list[$idx] = $Entry
    } else {
        $list += $Entry
    }
    $Cfg.Peers = @($list)
}

function Protect-Secret([string]$PlainText) {
    $entropy = [System.Text.Encoding]::UTF8.GetBytes('WinRDPAutoConnectPlus.Pair.v1')
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($PlainText)
    $protected = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    return [Convert]::ToBase64String($protected)
}

function Unprotect-Secret([string]$Value) {
    $entropy = [System.Text.Encoding]::UTF8.GetBytes('WinRDPAutoConnectPlus.Pair.v1')
    $protected = [Convert]::FromBase64String($Value)
    $bytes = [System.Security.Cryptography.ProtectedData]::Unprotect($protected, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    return [System.Text.Encoding]::UTF8.GetString($bytes)
}

# ------------------------------ 配对码（包含共享账号随机密码） ------------------------------

function ConvertTo-PairingCodeFromHost($HostCfg) {
    $st = Get-TailscaleStatus
    $ip = ''
    if ($st) { $ip = Get-TailscaleSelfIPv4 $st }
    if (-not $ip) { $ip = [string]$HostCfg.TailscaleIP }
    $tsHost = if ($HostCfg.TailscaleHostName) { [string]$HostCfg.TailscaleHostName } else { [string]$HostCfg.ComputerName }
    $tsDns  = if ($HostCfg.TailscaleDNS) { [string]$HostCfg.TailscaleDNS } else { '' }
    $computer = if ($HostCfg.ComputerName) { [string]$HostCfg.ComputerName } else { [string]$env:COMPUTERNAME }
    $payload = [ordered]@{
        v = 1
        n = $tsHost
        d = $tsDns
        c = $computer
        i = $ip
        s = [string]$HostCfg.ShareName
        u = "$computer\$($HostCfg.ShareUser)"
        p = [string]$HostCfg.Password
    }
    $json = $payload | ConvertTo-Json -Compress
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($json))
    $b64 = $b64.Replace('+', '-').Replace('/', '_').TrimEnd('=')
    return ('TSF1-' + $b64)
}

function ConvertFrom-PairingCode([string]$Code) {
    $s = ([string]$Code).Trim().Trim('"').Trim("'")
    $s = $s -replace '\s', ''
    if (-not $s.StartsWith('TSF1-')) { throw '配对码格式不正确（应以 TSF1- 开头）。' }
    $b64 = $s.Substring(5).Replace('-', '+').Replace('_', '/')
    switch ($b64.Length % 4) {
        2 { $b64 += '==' }
        3 { $b64 += '=' }
        1 { throw '配对码长度不正确。' }
    }
    try {
        $json = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))
        $obj = $json | ConvertFrom-Json
    } catch {
        throw '配对码解码失败，请确认复制完整。'
    }
    if (-not $obj -or [int]$obj.v -ne 1) { throw '配对码版本不受支持。' }
    if ([string]::IsNullOrWhiteSpace([string]$obj.n) -or [string]::IsNullOrWhiteSpace([string]$obj.i) -or
        [string]::IsNullOrWhiteSpace([string]$obj.s) -or [string]::IsNullOrWhiteSpace([string]$obj.u) -or
        [string]::IsNullOrWhiteSpace([string]$obj.p)) {
        throw '配对码内容不完整。'
    }
    if ([string]$obj.s -notmatch '^[A-Za-z0-9_\-\$\.]+$') { throw '配对码中的共享名不合法。' }
    if ([string]$obj.i -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { throw '配对码中的 Tailscale IP 不合法。' }
    return $obj
}

function Import-PeerFromCode([string]$Code) {
    $data = ConvertFrom-PairingCode $Code
    $drv = ''
    if ($data.PSObject.Properties.Name -contains 'drv') { $drv = [string]$data.drv }
    $entry = [PSCustomObject]@{
        HostName    = [string]$data.n
        DNSName     = if ($data.PSObject.Properties.Name -contains 'd') { ([string]$data.d).TrimEnd('.') } else { '' }
        IP          = [string]$data.i
        Share       = [string]$data.s
        User        = [string]$data.u
        PasswordEnc = (Protect-Secret ([string]$data.p))
        DriveLetter = $drv
        PairedAt    = (Get-Date).ToString('o')
    }
    $cfg = Load-Config
    Upsert-PeerEntry -Cfg $cfg -Entry $entry
    $cfg.DefaultPeer = $entry.HostName
    Save-Config $cfg
    return $entry
}

function Read-PairingCodeInteractive {
    Write-Host ''
    Write-Info '请在另一台电脑上打开本工具，选择 [5] 显示本机配对码，复制后回到这里右键粘贴。'
    $code = Read-Trimmed '请粘贴配对码（直接回车取消）'
    if ([string]::IsNullOrWhiteSpace($code)) { return $null }
    try {
        $entry = Import-PeerFromCode -Code $code
        Write-Ok "配对成功：$($entry.HostName)  ->  \\$($entry.IP)\$($entry.Share)"
        return $entry
    } catch {
        Write-Err "配对码无效：$($_.Exception.Message)"
        return $null
    }
}

# ------------------------------ 主机端共享配置 ------------------------------

function Get-HostConfig {
    if (Test-Path -LiteralPath $HostConfigPath) {
        try {
            $text = [System.IO.File]::ReadAllText($HostConfigPath, [System.Text.Encoding]::UTF8)
            return ($text | ConvertFrom-Json)
        } catch { return $null }
    }
    return $null
}

function Write-HostConfigFile($Obj) {
    if (-not (Test-Path -LiteralPath $HostDir)) { New-Item -ItemType Directory -Path $HostDir -Force | Out-Null }
    $json = $Obj | ConvertTo-Json -Depth 5
    [System.IO.File]::WriteAllText($HostConfigPath, $json, (New-Object System.Text.UTF8Encoding($false)))
}

function New-SharePassword {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
    $bytes = New-Object byte[] 28
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $bytes) {
        [void]$sb.Append($chars[([int]$b % $chars.Length)])
    }
    return $sb.ToString()
}

function Invoke-ShareSetupCore {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$OwnerSid = '',
        [switch]$RotatePassword
    )
    if (-not (Test-IsAdmin)) { throw '该操作需要管理员权限。' }
    if ([string]::IsNullOrWhiteSpace($Path)) { throw '共享路径不能为空。' }
    $Path = [System.IO.Path]::GetFullPath($Path.Trim().Trim('"'))
    if (-not [System.IO.Path]::IsPathRooted($Path)) { throw '共享路径必须是绝对路径。' }
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { throw "共享路径不是目录：$Path" }

    $st = Get-TailscaleStatus
    if (-not $st -or $st.BackendState -ne 'Running') { throw 'Tailscale 未运行或未登录，请先启动并登录 Tailscale。' }
    $ip = Get-TailscaleSelfIPv4 $st
    if (-not $ip) { throw '未获取到本机 Tailscale IPv4 地址。' }

    $existingHost = Get-HostConfig
    $password = ''
    if (-not $RotatePassword -and $existingHost -and $existingHost.Password -and ([string]$existingHost.ShareUser -eq $ShareUser)) {
        $password = [string]$existingHost.Password
    }
    if ([string]::IsNullOrWhiteSpace($password)) { $password = New-SharePassword }

    $sec = ConvertTo-SecureString $password -AsPlainText -Force
    $localUser = Get-LocalUser -Name $ShareUser -ErrorAction SilentlyContinue
    if ($localUser) {
        Set-LocalUser -Name $ShareUser -Password $sec -PasswordNeverExpires:$true -UserMayChangePassword:$false -Description 'Tailnet SMB share (WinRDPAutoConnectPlus)'
        if (-not $localUser.Enabled) { Enable-LocalUser -Name $ShareUser }
    } else {
        New-LocalUser -Name $ShareUser -Password $sec -FullName 'TailShare SMB' -Description 'Tailnet SMB share (WinRDPAutoConnectPlus)' -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
    }

    $computer = [string]$env:COMPUTERNAME
    $acct = "$computer\$ShareUser"
    $icOut = @(& icacls.exe $Path /grant "${acct}:(OI)(CI)M" 2>&1 | ForEach-Object { $_.ToString() })
    if ($LASTEXITCODE -ne 0) { throw "授予共享账号 NTFS 权限失败：$($icOut -join ' ')" }
    if ($OwnerSid -match '^S-1-[0-9\-]+$') {
        $icOut2 = @(& icacls.exe $Path /grant "*${OwnerSid}:(OI)(CI)M" 2>&1 | ForEach-Object { $_.ToString() })
        if ($LASTEXITCODE -ne 0) { Write-Warn "授予本机用户访问权限时出现提示：$($icOut2 -join ' ')" }
    }

    Set-Service -Name 'LanmanServer' -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service -Name 'LanmanServer' -ErrorAction SilentlyContinue

    # 共享名固定为 TailShare；每次重建，确保权限/加密选项干净一致
    $share = Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue
    if ($share) { Remove-SmbShare -Name $ShareName -Force | Out-Null }
    $newShareArgs = @{
        Name         = $ShareName
        Path         = $Path
        ChangeAccess = @($acct)
        EncryptData  = $true
        Description  = 'TailShare encrypted SMB share'
    }
    New-SmbShare @newShareArgs | Out-Null

    # 仅允许 Tailscale 的 CGNAT 源地址访问 445，禁止公网/普通局域网直连
    Get-NetFirewallRule -DisplayName $ShareFirewallRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName $ShareFirewallRule -Group 'TailShare' -Direction Inbound -Action Allow `
        -Protocol TCP -LocalPort 445 -RemoteAddress '100.64.0.0/10' -Profile Any `
        -Description 'Allow SMB only from Tailscale range' | Out-Null

    $tsHost = if ($st.Self -and $st.Self.HostName) { [string]$st.Self.HostName } else { $computer }
    $tsDns  = if ($st.Self -and $st.Self.DNSName) { ([string]$st.Self.DNSName).TrimEnd('.') } else { '' }

    $hostCfg = [ordered]@{
        Version           = 1
        ShareName         = $ShareName
        ShareUser         = $ShareUser
        Password          = $password
        Path              = $Path
        ComputerName      = $computer
        TailscaleHostName = $tsHost
        TailscaleDNS      = $tsDns
        TailscaleIP       = $ip
        FirewallRule      = $ShareFirewallRule
        UpdatedAt         = (Get-Date).ToString('o')
    }
    Write-HostConfigFile $hostCfg
    # host.json 含共享密码：收紧为仅 SYSTEM/Administrators 可写、当前登录用户只读
    $readSid = ''
    if ($OwnerSid -match '^S-1-[0-9\-]+$') { $readSid = $OwnerSid }
    else { try { $readSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch { } }
    if ($readSid -match '^S-1-[0-9\-]+$') {
        $aclOut = @(& icacls.exe $HostConfigPath /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' "*${readSid}:R" 2>&1 | ForEach-Object { $_.ToString() })
        if ($LASTEXITCODE -ne 0) { Write-Warn "收紧 host.json 访问权限时出现提示：$($aclOut -join ' ')" }
    }

    $verify = Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue
    if (-not $verify) { throw '共享创建后未找到 TailShare 共享。' }

    return [PSCustomObject]@{
        Ok       = $true
        Path     = $Path
        IP       = $ip
        Computer = $computer
        Rotated  = [bool]$RotatePassword
    }
}

function Request-ShareSetup {
    param([Parameter(Mandatory = $true)][string]$Path, [switch]$RotatePassword)
    Ensure-DataDirs
    if (-not (Test-Path -LiteralPath $SetupReqDir)) { New-Item -ItemType Directory -Path $SetupReqDir -Force | Out-Null }
    $ownerSid = ''
    try { $ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch { }
    $req = [ordered]@{
        Path           = $Path
        OwnerSid       = $ownerSid
        RotatePassword = [bool]$RotatePassword
    }
    [System.IO.File]::WriteAllText($SetupReqPath, ($req | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $SetupResPath) { Remove-Item -LiteralPath $SetupResPath -Force -ErrorAction SilentlyContinue }

    Write-Info '正在请求管理员权限（请在 UAC 窗口中点「是」，随后等待自动完成）...'
    $argStr = '/c ""' + $ScriptPath + '" --setup-share"'
    try {
        # 隐藏提权辅助窗口：进度与结果由主窗口显示，避免误点/拖动控制台触发“选择/快速编辑”而暂停
        $proc = Start-Process -FilePath 'cmd.exe' -ArgumentList $argStr -Verb RunAs -PassThru -Wait -WindowStyle Hidden
    } catch {
        Write-Err '未获得管理员权限（UAC 被取消或失败），本机共享未修改。'
        return $null
    }
    if (-not (Test-Path -LiteralPath $SetupResPath)) {
        Write-Err '管理员配置进程未返回结果，本机共享未确认配置成功。'
        return $null
    }
    try {
        $res = [System.IO.File]::ReadAllText($SetupResPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    } catch {
        Write-Err '无法解析管理员配置结果。'
        return $null
    }
    if (-not $res.ok) {
        Write-Err ("共享配置失败：" + [string]$res.error)
        return $null
    }
    return $res
}

function Show-PairingCode {
    $h = Get-HostConfig
    if (-not $h) {
        Write-Warn '本机尚未配置共享目录。请先运行菜单 [6]「配置/更改本机共享目录」。'
        return $false
    }
    try {
        $code = ConvertTo-PairingCodeFromHost $h
    } catch {
        Write-Err "生成配对码失败：$($_.Exception.Message)"
        return $false
    }
    Write-Title '本机配对码（在另一台电脑上粘贴使用）'
    Write-Host ''
    Write-Host "  $code" -ForegroundColor Green
    Write-Host ''
    Write-Info "共享目录: $($h.Path)"
    Write-Info "远程路径: \\$($h.TailscaleIP)\$($h.ShareName)    共享账号: $($h.ComputerName)\$($h.ShareUser)"
    Write-Info "共享密码: $($h.Password)  （Mac 访问时需要；Windows 客户端粘贴配对码即可，无需手输）"
    try {
        Set-Clipboard -Value $code
        Write-Ok '配对码已复制到剪贴板。'
    } catch {
        Write-Warn '未能自动复制到剪贴板，请手动选中上面的配对码复制。'
    }
    Write-Warn '配对码内含共享密码，请像密码一样保管，不要发给不可信任的人。'
    Write-Info 'Mac 访问：Finder → 前往 → 连接服务器 → 输入 smb://<上方Tailscale IP>/TailShare，用户填共享账号，密码填共享密码。'
    return $true
}

function Invoke-ShareSetupWizard {
    $existing = Get-HostConfig
    Write-Title '配置本机共享目录（供另一台电脑通过 Tailscale 访问）'
    Write-Info '安全说明：仅 Tailscale 加密网段 100.64.0.0/10 可访问 445 端口；共享走 SMB3 加密；使用独立非管理员账号 TailShare。'
    Write-Host ''
    Write-Host '  请选择要共享给另一台电脑的目录：'
    Write-Host '  [1] 我的用户目录（推荐）：对方可直接访问桌面、文档、下载、图片等' -ForegroundColor Green
    Write-Host "      $env:USERPROFILE"
    Write-Host '  [2] 专用交换目录（最安全）：只共享一个空目录，需要手动把文件放进去'
    Write-Host "      $env:SystemDrive\TailShare"
    Write-Host '  [3] 自定义目录或整块数据盘（例如 D:\ 或 D:\Projects）'
    if ($existing) { Write-Info "当前已共享：$($existing.Path)" }
    Write-Host ''
    $sel = Read-Trimmed '请输入选项 [默认 1]'
    if ($null -eq $sel) { return $false }
    if ([string]::IsNullOrWhiteSpace($sel) -or $sel -eq '1') {
        $path = $env:USERPROFILE
    } elseif ($sel -eq '2') {
        $path = Join-Path ($env:SystemDrive + '\') 'TailShare'
    } elseif ($sel -eq '3') {
        $path = (Read-Trimmed '请输入要共享的目录或磁盘绝对路径（例如 D:\ 或 D:\Projects）').Trim('"')
        if ([string]::IsNullOrWhiteSpace($path)) { Write-Warn '已取消。'; return $false }
    } else {
        Write-Warn '无效选项，已取消。'
        return $false
    }
    $path = [Environment]::ExpandEnvironmentVariables($path.Trim().Trim('"'))
    if (-not [System.IO.Path]::IsPathRooted($path)) { Write-Err '必须输入绝对路径（例如 D:\Projects）。'; return $false }
    try { $path = [System.IO.Path]::GetFullPath($path) } catch { Write-Err '路径格式不正确。'; return $false }

    $root = [System.IO.Path]::GetPathRoot($path).TrimEnd('\')
    $sysRoot = ([System.IO.Path]::GetPathRoot($env:SystemDrive + '\')).TrimEnd('\')
    if ($path.TrimEnd('\') -ieq $root -and $root -ieq $sysRoot) {
        Write-Warn '警告：你正在共享整个系统盘（C:\）。共享账号将拥有 C 盘根目录的修改权限，风险较高！'
        $confirm = Read-Host '确认共享整个系统盘？请输入大写 YES 继续'
        if ($confirm -cne 'YES') { Write-Info '已取消。'; return $false }
    }
    if (Test-Path -LiteralPath $path -PathType Leaf) { Write-Err '这是一个文件，不是目录，无法作为共享根目录。'; return $false }
    if (-not (Test-Path -LiteralPath $path)) {
        $mk = Read-Host "目录不存在：$path`n是否创建？[默认 Y]"
        if ($mk -match '^[Nn]') { Write-Info '已取消。'; return $false }
    }
    if ($existing) {
        Write-Info '将保留当前配对密码（另一台电脑原来保存的配对码继续有效）；仅更新共享目录、权限和防火墙。'
    } else {
        Write-Info '首次配置将生成随机的 28 位共享密码和配对码。'
    }

    $res = Request-ShareSetup -Path $path -RotatePassword:$false
    if (-not $res) { return $false }
    Write-Ok "本机共享已配置：$($res.Path)  ->  \\$($res.IP)\$ShareName"
    Show-PairingCode | Out-Null
    return $true
}

function Reset-SharePassword {
    $h = Get-HostConfig
    if (-not $h) { Write-Warn '本机尚未配置共享目录，无法重置。请先运行菜单 [6]。'; return }
    Write-Warn "将重置本机共享密码，另一台电脑已保存的旧配对码会立即失效，需要重新输入新配对码。"
    $ans = Read-Trimmed '确认重置请输入大写 YES'
    if ($ans -cne 'YES') { Write-Info '已取消。'; return }
    $res = Request-ShareSetup -Path ([string]$h.Path) -RotatePassword
    if (-not $res) { return }
    Write-Ok '共享密码已重置，并已生成新配对码。'
    Show-PairingCode | Out-Null
}

# ------------------------------ SMB 客户端：连接与挂载 ------------------------------

function Test-TcpPort {
    param([Parameter(Mandatory = $true)][string]$Target, [int]$Port = 445, [int]$TimeoutMs = 2500)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($Target, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $client.EndConnect($iar)
        return $true
    } catch {
        return $false
    } finally {
        try { $client.Close() } catch { }
    }
}

function Get-FreeDriveLetter([string]$Preferred = '') {
    $candidates = @()
    if ($Preferred -match '^[A-Za-z]:$') { $candidates += $Preferred.ToUpper() }
    foreach ($l in @('Z:', 'Y:', 'X:', 'W:', 'V:', 'U:', 'T:', 'S:', 'R:')) {
        if ($candidates -notcontains $l) { $candidates += $l }
    }
    foreach ($l in $candidates) {
        $name = $l.TrimEnd(':')
        if (-not (Get-PSDrive -Name $name -ErrorAction SilentlyContinue)) { return $l }
    }
    throw '没有可用的盘符（R: 到 Z: 均被占用）。请先在资源管理器中断开一个网络驱动器。'
}

function Get-SmbShareHint([string]$Output) {
    if ($Output -match '1219') { return '同一台服务器已有使用其他账号的连接。请断开该服务器上的所有旧共享盘，然后重新运行本工具。' }
    if ($Output -match '1326') { return '用户名或密码错误：对端可能重置了共享密码/配对码，请在对端重新显示配对码并在这里重新导入。' }
    if ($Output -match '1272|取消') { return '连接被取消：请确认对端开启了共享，且对端共享账号密码正确。' }
    if ($Output -match '53') { return '找不到网络路径：请确认对端在线、Tailscale 正常、445 端口可达。' }
    if ($Output -match '67') { return '找不到共享名 TailShare：对端尚未配置共享目录，或共享被删除。' }
    if ($Output -match '1231|1232|51') { return '网络不可达：请检查 Tailscale 连接、对端防火墙和网络。' }
    if ($Output -match '5|拒绝访问') { return '拒绝访问：共享账号无权限，或对端配对码已更新，请重新导入新配对码。' }
    return '请根据下方系统返回信息排查；如是密码/配对码问题，请在对端重新生成配对码并重新导入。'
}

function Mount-PeerShare {
    param([Parameter(Mandatory = $true)][string]$PeerName, [switch]$NoOpen)
    $cfg = Load-Config
    $entry = Get-PeerEntry $cfg $PeerName
    if (-not $entry) { throw "尚未配对设备「$PeerName」。请先输入它的配对码。" }

    $live = Find-LivePeer -PeerHostName ([string]$entry.HostName) -DNSName ([string]$entry.DNSName) -IP ([string]$entry.IP)
    $ip = if ($live) { [string]$live.IP } else { [string]$entry.IP }
    if ([string]::IsNullOrWhiteSpace($ip)) { throw '无法解析对端的 Tailscale IP。' }
    $stateText = if ($live) { if ($live.Online) { '在线' } else { '离线' } } else { '不在当前 Tailscale 设备列表中' }
    Write-Info "正在连接 $($entry.HostName) ($ip)  ·  Tailscale 状态：$stateText ..."

    $portOk = $false
    for ($attempt = 0; $attempt -lt 2 -and -not $portOk; $attempt++) {
        $portOk = Test-TcpPort -Target $ip -Port 445 -TimeoutMs 2500
        if (-not $portOk) { Start-Sleep -Milliseconds 700 }
    }
    if (-not $portOk) {
        throw ("无法连接 $($entry.HostName) ($ip) 的 445 端口（Tailscale 状态：$stateText）。`n" +
               "可能原因：`n" +
               "  1) 对方电脑未开机、睡眠，或 Tailscale 离线；`n" +
               "  2) 对方尚未运行本工具的「配置本机共享目录」（菜单 [6]）；`n" +
               "  3) 对方防火墙或第三方安全软件拦截了 445；`n" +
               "  4) Tailscale 管理后台 ACL 阻止了访问。")
    }

    try {
        $plain = Unprotect-Secret -Value ([string]$entry.PasswordEnc)
    } catch {
        throw '本机保存的配对凭据无法解密（可能配置来自其他 Windows 用户）。请重新输入对方的新配对码。'
    }

    $unc = "\\$ip\$($entry.Share)"
    $drive = $null

    # 如果同一个 UNC 已经挂载，沿用它的盘符（随后会改名重挂，刷新凭据）
    foreach ($m in @(Get-SmbMapping -ErrorAction SilentlyContinue)) {
        if ($m.RemotePath -and ([string]$m.RemotePath) -ieq $unc) { $drive = [string]$m.LocalPath; break }
    }
    if (-not $drive) { $drive = Get-FreeDriveLetter -Preferred ([string]$entry.DriveLetter) }
    if ($drive -notmatch '^[A-Za-z]:$') { $drive = $drive + ':' }

    $ok = $false
    $output = ''
    for ($attempt = 0; $attempt -lt 2 -and -not $ok; $attempt++) {
        $existing = @(Get-SmbMapping -ErrorAction SilentlyContinue) | Where-Object { $_.RemotePath -and ([string]$_.RemotePath) -ieq $unc } | Select-Object -First 1
        if ($existing) {
            & net.exe use ([string]$existing.LocalPath) /delete /y 2>$null | Out-Null
            $drive = [string]$existing.LocalPath
        }
        $lines = & net.exe use $drive $unc $plain "/user:$($entry.User)" '/persistent:yes' 2>&1
        $code = $LASTEXITCODE
        $output = (@($lines) | ForEach-Object { $_.ToString() }) -join "`n"
        if ($code -eq 0) { $ok = $true; break }
        if ($attempt -eq 0 -and $output -match '1219') {
            # 同一服务器存在其它账号连接时先清理该服务器的旧映射，再重试一次
            foreach ($m in @(Get-SmbMapping -ErrorAction SilentlyContinue)) {
                if ($m.RemotePath -and ([string]$m.RemotePath) -like "\\$ip\*") {
                    & net.exe use ([string]$m.LocalPath) /delete /y 2>$null | Out-Null
                }
            }
            Start-Sleep -Milliseconds 400
            continue
        }
        break
    }
    if (-not $ok) {
        $hint = Get-SmbShareHint $output
        throw ("挂载共享盘失败：$hint`n系统返回：$($output.Trim())")
    }

    Start-Sleep -Milliseconds 300
    $entry.IP = $ip
    $entry.DriveLetter = $drive
    $entry.LastConnected = (Get-Date).ToString('o')
    if ($live -and $live.DNSName) { $entry.DNSName = $live.DNSName }
    Upsert-PeerEntry -Cfg $cfg -Entry $entry
    Save-Config $cfg

    if (-not $NoOpen) {
        try { Start-Process -FilePath ($drive + '\') } catch { }
    }
    return [PSCustomObject]@{ Drive = $drive; Path = ($drive + '\'); Unc = $unc; IP = $ip }
}

function Disconnect-PeerShareInteractive {
    $cfg = Load-Config
    $mappings = @(Get-SmbMapping -ErrorAction SilentlyContinue | Where-Object { $_.RemotePath -and ([string]$_.RemotePath).StartsWith('\\') })
    Write-Title '断开已挂载的共享盘'
    if ($mappings.Count -eq 0) { Write-Info '当前没有已挂载的远端共享盘。'; return }
    for ($i = 0; $i -lt $mappings.Count; $i++) {
        $m = $mappings[$i]
        Write-Host ("  [{0}] {1}  ->  {2}   状态: {3}" -f ($i + 1), $m.LocalPath, $m.RemotePath, $m.Status)
    }
    Write-Host '  [A] 断开全部    [Q] 取消' -ForegroundColor DarkGray
    $sel = Read-Trimmed '请选择要断开的编号'
    if ($sel -match '^[Qq]$' -or [string]::IsNullOrWhiteSpace($sel)) { return }
    $targets = @()
    if ($sel -match '^[Aa]$') { $targets = $mappings }
    else {
        $idx = 0
        if ([int]::TryParse($sel, [ref]$idx) -and $idx -ge 1 -and $idx -le $mappings.Count) { $targets = @($mappings[$idx - 1]) }
        else { Write-Warn '无效输入。'; return }
    }
    foreach ($m in $targets) {
        $local = [string]$m.LocalPath
        & net.exe use $local /delete /y 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Ok "已断开 $local  ($($m.RemotePath))"
            foreach ($p in @($cfg.Peers)) {
                if ($p -and ([string]$p.DriveLetter) -ieq $local) { $p.DriveLetter = '' }
            }
        } else {
            Write-Warn "断开 $local 失败，可能仍被文件占用；请关闭占用该盘的程序后重试。"
        }
    }
    Save-Config $cfg
}

# ------------------------------ RDP 远程桌面（保留原版安全/高清优化） ------------------------------

function Test-HostInitialized {
    try {
        $tsReg = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop
        $rdpTcp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop
        $winStations = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations' -ErrorAction SilentlyContinue
        $policyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
        $policy = if (Test-Path $policyPath) { Get-ItemProperty $policyPath -ErrorAction SilentlyContinue } else { $null }
        $rdpOn  = ($tsReg.fDenyTSConnections -eq 0)
        $nlaOn  = ($rdpTcp.UserAuthentication -eq 1) -and ($rdpTcp.SecurityLayer -eq 2)
        $fps60  = ($winStations -and $winStations.DWMFRAMEINTERVAL -eq 15)
        $avc444 = ($policy -and $policy.AVC444ModePreferred -eq 1)
        return ($rdpOn -and $nlaOn -and $fps60 -and $avc444)
    } catch {
        return $false
    }
}

function Ensure-RegistryValue([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

function Invoke-HostConfigurationRdp {
    Write-Title '本机远程桌面 (RDP) 安全与高清配置'
    $ed = Get-WindowsEditionInfo
    Write-Info "本机名称: $($ed.ComputerName)"
    Write-Info "系统版本: $($ed.OSPrefix) $($ed.EditionID) ($($ed.DisplayVersion), Build $($ed.Build))"

    if ($ed.SupportsRdpHost) {
        Write-Ok '系统版本支持 Windows 原生远程桌面 (RDP) 服务端！'

        Write-Info '1/4 开启远程桌面并配置强安全策略 (NLA + TLS + 高强度加密)...'
        Ensure-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' 0
        Ensure-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication' 1
        Ensure-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'SecurityLayer' 2
        Ensure-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'MinEncryptionLevel' 3
        Set-Service -Name 'TermService' -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service -Name 'TermService' -ErrorAction SilentlyContinue
        Write-Ok 'RDP 服务端与 NLA/TLS 安全加固已完成。'

        Write-Info '2/4 配置 60FPS 帧率、H.264/AVC 444 硬件编码与 UDP 双通道加速...'
        Ensure-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations' 'DWMFRAMEINTERVAL' 15
        $policyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
        Ensure-RegistryValue $policyPath 'AVC444ModePreferred' 1
        Ensure-RegistryValue $policyPath 'AVCHardwareEncodePreferred' 1
        Ensure-RegistryValue $policyPath 'bEnumerateHWBeforeSW' 1
        Ensure-RegistryValue $policyPath 'SelectTransport' 0
        Ensure-RegistryValue $policyPath 'ColorDepth' 5
        Ensure-RegistryValue $policyPath 'fEnableVirtualizedGraphics' 1
        Ensure-RegistryValue $policyPath 'MaxCompressionLevel' 2
        Ensure-RegistryValue "$policyPath\Client" 'fClientDisableUDP' 0
        Write-Ok '60FPS + AVC444 硬件加速 + UDP 传输优化已完成。'

        Write-Info '3/4 收紧 RDP 防火墙（仅放行 Tailscale 加密网段与受信任私有局域网）...'
        try {
            Get-NetFirewallRule -Name 'RemoteDesktop-UserMode-In-TCP','RemoteDesktop-UserMode-In-UDP' -ErrorAction SilentlyContinue |
                Disable-NetFirewallRule -ErrorAction SilentlyContinue
            $ruleNames = @(
                'WinRDP-Secure-Tailscale-TCP',
                'WinRDP-Secure-Tailscale-UDP',
                'WinRDP-Secure-PrivateLAN-TCP',
                'WinRDP-Secure-PrivateLAN-UDP'
            )
            foreach ($rn in $ruleNames) {
                Get-NetFirewallRule -DisplayName $rn -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            }
            New-NetFirewallRule -DisplayName 'WinRDP-Secure-Tailscale-TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 3389 -RemoteAddress '100.64.0.0/10' -Profile Any | Out-Null
            New-NetFirewallRule -DisplayName 'WinRDP-Secure-Tailscale-UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 3389 -RemoteAddress '100.64.0.0/10' -Profile Any | Out-Null
            New-NetFirewallRule -DisplayName 'WinRDP-Secure-PrivateLAN-TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 3389 -RemoteAddress 'LocalSubnet' -Profile Private,Domain | Out-Null
            New-NetFirewallRule -DisplayName 'WinRDP-Secure-PrivateLAN-UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 3389 -RemoteAddress 'LocalSubnet' -Profile Private,Domain | Out-Null
            Write-Ok '防火墙安全收紧完成（3389 端口对公网不可见）。'
        } catch {
            Write-Warn "防火墙规则设置出现提示：$($_.Exception.Message)"
        }
    } else {
        Write-Warn "检测到本机是家庭版 ($($ed.EditionID))，不支持作为 Windows RDP 被控端。"
        Write-Warn '本机仍可作为【主控端】远程连接另一台专业版电脑；文件互通功能在家庭版上不受影响。'
        Ensure-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\Client' 'fClientDisableUDP' 0
    }

    Write-Info '4/4 检查安全加密组网工具 Tailscale...'
    $tsExe = Get-TailscaleExe
    if (-not $tsExe) {
        Write-Warn '未检测到 Tailscale。Tailscale 基于 WireGuard 端到端加密，可免费安全直连两台电脑。'
        $ans = Read-Host '是否立即自动安装 Tailscale？(Y=自动安装 / N=跳过) [默认 Y]'
        if ([string]::IsNullOrWhiteSpace($ans) -or $ans -match '^[Yy]') {
            $winget = Get-Command 'winget.exe' -ErrorAction SilentlyContinue
            if ($winget) {
                Write-Info '正在通过 winget 安装 Tailscale，请稍候...'
                & winget install --id Tailscale.Tailscale -e --accept-source-agreements --accept-package-agreements
                $tsExe = Get-TailscaleExe
            }
            if (-not $tsExe) {
                Write-Warn '自动安装未完成，正在打开 Tailscale 官网下载页，请手动下载安装后重新运行。'
                Start-Process 'https://tailscale.com/download/windows'
            } else {
                Write-Ok 'Tailscale 安装成功！'
            }
        }
    } else {
        Write-Ok "已检测到 Tailscale: $tsExe"
    }

    if ($tsExe) {
        $st = Get-TailscaleStatus
        if (-not $st -or $st.BackendState -ne 'Running') {
            Write-Warn 'Tailscale 尚未登录。请在接下来的浏览器窗口中登录你的账号（两台电脑必须登录同一个账号）。'
            try { Start-Process -FilePath $tsExe -ArgumentList 'up' -NoNewWindow -Wait } catch { Write-Warn '请手动点击右下角任务栏的 Tailscale 图标完成登录。' }
        } else {
            Write-Ok "Tailscale 已在线！本机安全内网 IP: $(Get-TailscaleSelfIPv4 $st)"
        }
    }

    Write-Host ''
    Write-Ok '远程桌面（RDP）初始化配置完成！'
    Write-Warn '注意：1) 建议重启一次本机（或重启远程桌面服务）以让 60FPS/AVC444 策略完全生效。'
    Write-Warn '      2) 请确保被控电脑已设置 Windows 登录密码（空密码默认无法 RDP 登录）。'
    Write-Host ''
}

function Invoke-ElevatedRdpSetup {
    Write-Info '正在请求管理员权限以完成 RDP 安全加固、高清画质优化与网络配置...'
    $argStr = '/c ""' + $ScriptPath + '" --setup-rdp"'
    try {
        $proc = Start-Process -FilePath 'cmd.exe' -ArgumentList $argStr -Verb RunAs -PassThru -Wait
        return ($proc.ExitCode -eq 0)
    } catch {
        Write-Err '未获得管理员权限，无法自动修改系统设置。'
        return $false
    }
}

function Build-HdRdpFile([string]$TargetHost, [string]$Username) {
    Ensure-DataDirs
    $safeName = ($TargetHost -replace '[^a-zA-Z0-9\.\-_]', '_')
    $rdpPath = Join-Path $RdpDir "$safeName.rdp"
    $lines = @(
        "full address:s:$TargetHost",
        "prompt for credentials:i:0",
        "administrative session:i:0",
        "screen mode id:i:2",
        "use multimon:i:0",
        "desktopwidth:i:1920",
        "desktopheight:i:1080",
        "session bpp:i:32",
        "compression:i:1",
        "keyboardhook:i:2",
        "audiocapturemode:i:0",
        "videoplaybackmode:i:1",
        "connection type:i:7",
        "networkautodetect:i:1",
        "bandwidthautodetect:i:1",
        "displayconnectionbar:i:1",
        "enableworkspacereconnect:i:0",
        "disable wallpaper:i:0",
        "allow font smoothing:i:1",
        "allow desktop composition:i:1",
        "disable full window drag:i:0",
        "disable menu anims:i:0",
        "disable themes:i:0",
        "disable cursor setting:i:0",
        "bitmapcachepersistenable:i:1",
        "audiomode:i:0",
        "redirectprinters:i:0",
        "redirectcomports:i:0",
        "redirectsmartcards:i:0",
        "redirectwebauthn:i:1",
        "redirectclipboard:i:1",
        "redirectposdevices:i:0",
        "autoreconnection enabled:i:1",
        "authentication level:i:2",
        "promptcredentialonce:i:1",
        "negotiate security layer:i:1",
        "enablecredsspsupport:i:1",
        "smart sizing:i:1",
        "dynamic resolution:i:1"
    )
    if (-not [string]::IsNullOrWhiteSpace($Username)) { $lines += "username:s:$Username" }
    [System.IO.File]::WriteAllLines($rdpPath, $lines, [System.Text.Encoding]::Unicode)
    return $rdpPath
}

function Ensure-SavedCredential([string]$TargetHost, [string]$DefaultUser) {
    $cmdkeyList = (& cmdkey.exe /list:"TERMSRV/$TargetHost" 2>$null) -join "`n"
    if ($cmdkeyList -match 'TERMSRV/') { return $DefaultUser }

    Write-Host ''
    Write-Info "首次连接目标 [$TargetHost]，建议将登录凭据加密保存到 Windows 凭据管理器（脚本不存明文密码）。"
    Write-Warn '用户名说明：本地账号直接填用户名（如 Administrator）；微软账号请填 MicrosoftAccount\你的邮箱'
    $saveChoice = Read-Host '是否保存凭据以便下次免输密码一键直连？(Y=保存 / N=每次手动输入) [默认 Y]'
    if ([string]::IsNullOrWhiteSpace($saveChoice) -or $saveChoice -match '^[Yy]') {
        $userPrompt = if ($DefaultUser) { "请输入对方电脑的 Windows 用户名 [默认 $DefaultUser]" } else { '请输入对方电脑的 Windows 用户名' }
        $user = Read-Trimmed $userPrompt
        if ([string]::IsNullOrWhiteSpace($user)) { $user = $DefaultUser }
        if ([string]::IsNullOrWhiteSpace($user)) { return '' }
        $secPass = Read-Host '请输入对方电脑的 Windows 登录密码（输入时隐藏）' -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPass)
        try { $plainPass = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        if (-not [string]::IsNullOrEmpty($plainPass)) {
            & cmdkey.exe /generic:"TERMSRV/$TargetHost" /user:"$user" /pass:"$plainPass" | Out-Null
            Write-Ok '已将登录凭据加密保存至 Windows 凭据管理器。'
        }
        return $user
    }
    return $DefaultUser
}

function Start-RdpConnect([string]$TargetHost, [string]$DisplayName, [string]$Username) {
    $usedUser = Ensure-SavedCredential -TargetHost $TargetHost -DefaultUser $Username
    $cfg = Load-Config
    $cfg.RdpTarget = [PSCustomObject]@{
        TargetHost  = $TargetHost
        DisplayName = $DisplayName
        Username    = [string]$usedUser
    }
    Save-Config $cfg
    $rdpFile = Build-HdRdpFile -TargetHost $TargetHost -Username ([string]$usedUser)
    Write-Host ''
    Write-Ok "正在通过安全加密高清通道连接：$DisplayName ($TargetHost) ..."
    Start-Process -FilePath 'mstsc.exe' -ArgumentList "`"$rdpFile`""
}

function Resolve-DefaultRdpTarget {
    $cfg = Load-Config
    $peer = $null
    if ($cfg.DefaultPeer) { $peer = Get-PeerEntry $cfg $cfg.DefaultPeer }
    if ($peer) {
        $live = Find-LivePeer -PeerHostName ([string]$peer.HostName) -DNSName ([string]$peer.DNSName) -IP ([string]$peer.IP)
        $ip = if ($live) { [string]$live.IP } else { [string]$peer.IP }
        if (-not [string]::IsNullOrWhiteSpace($ip)) {
            $u = ''
            if ($cfg.RdpTarget) { $u = [string]$cfg.RdpTarget.Username }
            return [PSCustomObject]@{ TargetHost = $ip; DisplayName = [string]$peer.HostName; Username = $u }
        }
    }
    if ($cfg.RdpTarget -and -not [string]::IsNullOrWhiteSpace([string]$cfg.RdpTarget.TargetHost)) {
        $rt = $cfg.RdpTarget
        $live = Find-LivePeer -PeerHostName ([string]$rt.DisplayName) -DNSName '' -IP ([string]$rt.TargetHost)
        $ip = if ($live) { [string]$live.IP } else { [string]$rt.TargetHost }
        $name = if ($rt.DisplayName) { [string]$rt.DisplayName } else { $ip }
        return [PSCustomObject]@{ TargetHost = $ip; DisplayName = $name; Username = [string]$rt.Username }
    }
    return $null
}

function Select-PeerForRdp {
    while ($true) {
        $peers = @(Get-TailscalePeers)
        Write-Title '选择要远程桌面连接的电脑'
        if ($peers.Count -gt 0) {
            Write-Info '已从 Tailscale 安全私有网络自动发现以下设备：'
            for ($i = 0; $i -lt $peers.Count; $i++) {
                $p = $peers[$i]
                $stateText = if ($p.Online) { '在线' } else { '离线' }
                $color = if ($p.Online) { 'Green' } else { 'DarkGray' }
                Write-Host ("  [{0}] {1,-22}  IP: {2,-15}  系统: {3,-8}  状态: {4}" -f ($i + 1), $p.HostName, $p.IP, $p.OS, $stateText) -ForegroundColor $color
            }
        } else {
            Write-Warn '未在 Tailscale 中发现其他设备（请确认两台电脑都已安装并登录同一个 Tailscale 账号）。'
        }
        Write-Host '  [M] 手动输入目标 IP 或主机名' -ForegroundColor Cyan
        Write-Host '  [Q] 返回' -ForegroundColor DarkGray
        $choice = Read-Trimmed '请输入选项并回车'
        if ($null -eq $choice -or $choice -match '^[Qq]$') { return }
        if ($choice -match '^[Mm]$') {
            $manualHost = Read-Trimmed '请输入目标电脑的 IP 或主机名'
            if (-not [string]::IsNullOrWhiteSpace($manualHost)) { Start-RdpConnect -TargetHost $manualHost -DisplayName $manualHost -Username '' }
            return
        }
        $idx = 0
        if ([int]::TryParse($choice, [ref]$idx) -and $idx -ge 1 -and $idx -le $peers.Count) {
            $picked = $peers[$idx - 1]
            Start-RdpConnect -TargetHost $picked.IP -DisplayName $picked.HostName -Username ''
            return
        }
        Write-Warn '无效输入，请重新选择。'
    }
}

# ------------------------------ 界面与流程 ------------------------------

function Show-PeerStatusTable($Cfg) {
    $peers = @(Get-TailscalePeers)
    if ($peers.Count -eq 0) {
        Write-Warn '未在 Tailscale 中发现其他设备（请确认两台电脑已登录同一个 Tailscale 账号并在线）。'
        return
    }
    Write-Info 'Tailscale 私有网络中的其他设备：'
    for ($i = 0; $i -lt $peers.Count; $i++) {
        $p = $peers[$i]
        $paired = Get-PeerEntryByLive $Cfg $p
        $pairedText = if ($paired) { '已配对' } else { '未配对' }
        $stateText = if ($p.Online) { '在线' } else { '离线' }
        $color = if ($p.Online) { 'Green' } else { 'DarkGray' }
        Write-Host ("  [{0}] {1,-24}  IP: {2,-15}  系统: {3,-8}  {4}  {5}" -f ($i + 1), $p.HostName, $p.IP, $p.OS, $stateText, $pairedText) -ForegroundColor $color
    }
}

function Show-Header {
    $cfg = Load-Config
    $st = Get-TailscaleStatus
    Write-Title '一键安全远程连接 · 数据互通版'
    if ($st -and $st.BackendState -eq 'Running') {
        $selfIp = Get-TailscaleSelfIPv4 $st
        Write-Info "本机: $env:COMPUTERNAME   Tailscale: $selfIp (在线)   系统: Windows"
    } else {
        Write-Warn 'Tailscale: 未运行或未登录，请先启动 Tailscale。'
    }
    $h = Get-HostConfig
    if ($h) {
        Write-Info "本机共享: 已配置 -> $($h.Path)   共享名: $($h.ShareName)   账号: $($h.ComputerName)\$($h.ShareUser)"
    } else {
        Write-Info '本机共享: 未配置（菜单 [6] 配置；配置后对方才能访问本机文件）'
    }
    if ($cfg.DefaultPeer) {
        $peer = Get-PeerEntry $cfg $cfg.DefaultPeer
        if ($peer) {
            $live = Find-LivePeer -PeerHostName ([string]$peer.HostName) -DNSName ([string]$peer.DNSName) -IP ([string]$peer.IP)
            $ip = if ($live) { [string]$live.IP } else { [string]$peer.IP }
            $state = if ($live) { if ($live.Online) { '在线' } else { '离线' } } else { '不在设备列表中' }
            $drv = if ($peer.DriveLetter) { "   上次盘符: $($peer.DriveLetter)" } else { '' }
            Write-Info "默认对端: $($peer.HostName) ($ip)   状态: $state   共享: $($peer.Share)$drv"
        } else {
            Write-Warn "默认对端配置异常：$($cfg.DefaultPeer)（可用菜单 [4] 重新设置）"
        }
    } else {
        Write-Info '默认对端: 未设置（菜单 [4] 切换/配对；首次使用可先配置共享并交换配对码）'
    }
}

function Connect-DefaultPeerInteractive {
    param([switch]$AlsoRdp)
    $cfg = Load-Config
    $peer = $null
    if ($cfg.DefaultPeer) { $peer = Get-PeerEntry $cfg $cfg.DefaultPeer }
    if (-not $peer) {
        Write-Warn '尚未设置默认对端或尚未配对。'
        Select-DefaultPeer
        $cfg = Load-Config
        if ($cfg.DefaultPeer) { $peer = Get-PeerEntry $cfg $cfg.DefaultPeer }
        if (-not $peer) { return }
    }
    try {
        $r = Mount-PeerShare -PeerName ([string]$peer.HostName)
        Write-Ok "共享盘已挂载：$($r.Path)  ->  $($r.Unc)"
        Write-Info '在资源管理器中打开该盘后：上传 = 把本地文件复制进去；下载 = 从该盘复制到本地。'
        if ($AlsoRdp) {
            $t = Resolve-DefaultRdpTarget
            if ($t) { Start-RdpConnect -TargetHost $t.TargetHost -DisplayName $t.DisplayName -Username $t.Username }
        }
    } catch {
        Write-Err $_.Exception.Message
    }
}

function Select-DefaultPeer {
    while ($true) {
        Show-Header
        $cfg = Load-Config
        $peers = @(Get-TailscalePeers)
        Write-Title '切换默认对端 / 输入新配对码'
        if ($peers.Count -gt 0) {
            Write-Info 'Tailscale 设备列表：'
            for ($i = 0; $i -lt $peers.Count; $i++) {
                $p = $peers[$i]
                $entry = Get-PeerEntryByLive $cfg $p
                $pairedText = if ($entry) { '已配对' } else { '未配对' }
                $stateText = if ($p.Online) { '在线' } else { '离线' }
                $color = if ($p.Online) { 'Green' } else { 'DarkGray' }
                Write-Host ("  [{0}] {1,-24}  IP: {2,-15}  系统: {3,-8}  {4}  {5}" -f ($i + 1), $p.HostName, $p.IP, $p.OS, $stateText, $pairedText) -ForegroundColor $color
            }
        } else {
            Write-Warn '未发现其他 Tailscale 设备。'
        }
        Write-Host ''
        Write-Host '  [P] 粘贴/输入配对码（添加或更新配对；会自动设为默认对端）' -ForegroundColor Cyan
        Write-Host '  [Q] 返回主菜单' -ForegroundColor DarkGray
        $choice = Read-Trimmed '请输入选项并回车'
        if ($choice -match '^[Qq]$' -or [string]::IsNullOrWhiteSpace($choice)) { return }
        if ($choice -match '^[Pp]$') {
            $entry = Read-PairingCodeInteractive
            if ($entry) { Write-Ok "已设为默认对端：$($entry.HostName)" }
            Read-Host '按回车继续'
            continue
        }
        $idx = 0
        if ([int]::TryParse($choice, [ref]$idx) -and $idx -ge 1 -and $idx -le $peers.Count) {
            $picked = $peers[$idx - 1]
            $entry = Get-PeerEntryByLive $cfg $picked
            if ($entry) {
                $cfg.DefaultPeer = [string]$entry.HostName
                Save-Config $cfg
                Write-Ok "默认对端已切换为：$($entry.HostName)（$($picked.IP)）"
            } else {
                Write-Warn "设备「$($picked.HostName)」尚未配对。请先在它上面运行本工具并显示配对码，然后选择 [P] 粘贴。"
                $ans = Read-Host '现在输入它的配对码？[默认 Y]'
                if ([string]::IsNullOrWhiteSpace($ans) -or $ans -match '^[Yy]') { Read-PairingCodeInteractive | Out-Null }
            }
            Read-Host '按回车继续'
            continue
        }
        Write-Warn '无效输入，请重新选择。'
    }
}

function Invoke-RdpSetupInteractive {
    if (Test-IsAdmin) { Invoke-HostConfigurationRdp }
    else { Invoke-ElevatedRdpSetup | Out-Null }
}

function Invoke-AutoConnect {
    $cfg = Load-Config
    $peer = if ($cfg.DefaultPeer) { Get-PeerEntry $cfg $cfg.DefaultPeer } else { $null }
    if (-not $peer) { return 'menu' }
    $live = Find-LivePeer -PeerHostName ([string]$peer.HostName) -DNSName ([string]$peer.DNSName) -IP ([string]$peer.IP)
    Show-Header
    if ($live -and -not $live.Online) {
        Write-Warn "$($peer.HostName) 在 Tailscale 中显示为离线，暂时无法自动挂载。请先让对方开机/联网并确认 Tailscale 在线。"
        return 'menu'
    }
    Write-Title '一键数据互通'
    Write-Info "本机 $env:COMPUTERNAME  <-->  对端 $($peer.HostName)（共享名 $($peer.Share)）"
    Write-Host '  3 秒后自动挂载对方共享盘并打开资源管理器...' -ForegroundColor Green
    Write-Host '  [Enter] 立即执行    [R] 同时打开远程桌面    [M] 进入主菜单' -ForegroundColor Yellow
    $alsoRdp = $false
    $toMenu = $false
    $deadline = (Get-Date).AddSeconds(3)
    while ((Get-Date) -lt $deadline) {
        if ([Console]::KeyAvailable) {
            $key = [Console]::ReadKey($true)
            if ($key.Key -eq 'M') { $toMenu = $true; break }
            elseif ($key.Key -eq 'R') { $alsoRdp = $true; break }
            elseif ($key.Key -eq 'Enter') { break }
        }
        Start-Sleep -Milliseconds 100
    }
    if ($toMenu) { return 'menu' }
    try {
        $r = Mount-PeerShare -PeerName ([string]$peer.HostName)
        Write-Ok "共享盘已挂载：$($r.Path)  ->  $($r.Unc)"
        if ($alsoRdp) {
            $t = Resolve-DefaultRdpTarget
            if ($t) { Start-RdpConnect -TargetHost $t.TargetHost -DisplayName $t.DisplayName -Username $t.Username }
        }
        Write-Info '上传 = 把本地文件复制到该盘；下载 = 从该盘复制到本地。'
        Start-Sleep -Seconds 1
        return 'done'
    } catch {
        Write-Err $_.Exception.Message
        Read-Host '按回车返回主菜单'
        return 'menu'
    }
}

function Invoke-FirstRunWizard {
    $st = Get-TailscaleStatus
    $selfIp = if ($st) { Get-TailscaleSelfIPv4 $st } else { '' }
    Write-Title '欢迎使用 一键安全远程连接 · 数据互通版'
    Write-Info "本机：$env:COMPUTERNAME    Tailscale IP：$(if ($selfIp) { $selfIp } else { '未获取到（请确认 Tailscale 已登录）' })"
    Write-Info '本版本 = 原版 RDP 一键远程 + Tailscale 内网加密文件共享（SMB）。旧版脚本和旧配置保持不变。'
    Write-Host ''
    Write-Host '  首次使用请选择：'
    Write-Host '  [1] 配置本机共享目录并生成配对码（建议先做；需要管理员权限）' -ForegroundColor Green
    Write-Host '  [2] 已拿到另一台电脑的配对码，现在配对并连接' -ForegroundColor Cyan
    Write-Host '  [3] 暂不配置，进入主菜单' -ForegroundColor DarkGray
    Write-Host ''
    Write-Info '两台电脑都要做一次 [1]，然后互相粘贴对方的配对码；之后双击即可一键挂载。'
    $sel = Read-Trimmed '请输入选项 [默认 1]'
    if ($null -eq $sel) { return }
    if ([string]::IsNullOrWhiteSpace($sel) -or $sel -eq '1') {
        Invoke-ShareSetupWizard | Out-Null
        Write-Host ''
        Write-Warn '重要：此时本机配对码在剪贴板中。请先把它粘贴到安全的地方（或发送到另一台电脑）保存好，再复制对方的配对码回来。'
        Write-Info '下一步：把本脚本带到另一台电脑，在另一台也运行 [1] 配置共享并取得对方的配对码；回到本机菜单 [4] → [P] 粘贴对方的配对码，即可配对。'
        Read-Host '按回车进入主菜单'
    } elseif ($sel -eq '2') {
        $entry = Read-PairingCodeInteractive
        if ($entry) {
            try {
                $r = Mount-PeerShare -PeerName ([string]$entry.HostName)
                Write-Ok "共享盘已挂载：$($r.Path)  ->  $($r.Unc)"
            } catch {
                Write-Err $_.Exception.Message
            }
        }
        Read-Host '按回车进入主菜单'
    } else {
        Write-Info '已跳过首次向导，可随时在菜单 [4]/[6] 完成配置。'
    }
}

function Invoke-MainMenu {
    while ($true) {
        Show-Header
        Write-Host ''
        Write-Host '  [1] 一键挂载并打开对方共享盘（默认对端）' -ForegroundColor Green
        Write-Host '  [2] 打开远程桌面（RDP，默认对端）' -ForegroundColor Cyan
        Write-Host '  [3] 挂载共享盘 + 同时打开远程桌面' -ForegroundColor Cyan
        Write-Host '  [4] 切换默认对端 / 输入新配对码' -ForegroundColor White
        Write-Host '  [5] 显示本机配对码（给另一台电脑粘贴）' -ForegroundColor Yellow
        Write-Host '  [6] 配置/更改本机共享目录（保留配对码）' -ForegroundColor Yellow
        Write-Host '  [7] 断开已挂载的共享盘' -ForegroundColor White
        Write-Host '  [8] 重新初始化远程桌面安全/高清配置（管理员）' -ForegroundColor White
        Write-Host '  [9] 重置本机共享密码（旧配对码失效）' -ForegroundColor Yellow
        Write-Host '  [R] 环境自检' -ForegroundColor DarkGray
        Write-Host '  [Q] 退出' -ForegroundColor DarkGray
        Write-Host ''
        $choice = Read-Trimmed '请输入选项并回车'
        if ($null -eq $choice) { return }
        if ([string]::IsNullOrWhiteSpace($choice)) { continue }
        if ($choice -match '^[Qq]$') { return }
        if ($choice -match '^[Rr]$') { Show-EnvironmentCheck; Read-Host '按回车返回主菜单'; continue }
        switch ($choice) {
            '1' { Connect-DefaultPeerInteractive; Read-Host '按回车返回主菜单' }
            '2' {
                $t = Resolve-DefaultRdpTarget
                if ($t) { Start-RdpConnect -TargetHost $t.TargetHost -DisplayName $t.DisplayName -Username $t.Username }
                else { Select-PeerForRdp }
                Read-Host '按回车返回主菜单'
            }
            '3' { Connect-DefaultPeerInteractive -AlsoRdp; Read-Host '按回车返回主菜单' }
            '4' { Select-DefaultPeer }
            '5' { Show-PairingCode | Out-Null; Read-Host '按回车返回主菜单' }
            '6' { Invoke-ShareSetupWizard | Out-Null; Read-Host '按回车返回主菜单' }
            '7' { Disconnect-PeerShareInteractive; Read-Host '按回车返回主菜单' }
            '8' { Invoke-RdpSetupInteractive; Read-Host '按回车返回主菜单' }
            '9' { Reset-SharePassword; Read-Host '按回车返回主菜单' }
            default { Write-Warn '无效输入，请重新选择。'; Start-Sleep -Milliseconds 600 }
        }
    }
}

# ------------------------------ 自检与测试辅助 ------------------------------

function Show-EnvironmentCheck {
    $ed = Get-WindowsEditionInfo
    $st = Get-TailscaleStatus
    $isAdmin = Test-IsAdmin
    Write-Title '数据互通版环境自检'
    Write-Info "本机: $($ed.ComputerName)    系统: $($ed.OSPrefix) $($ed.EditionID) ($($ed.DisplayVersion), Build $($ed.Build))"
    Write-Info "当前进程管理员: $isAdmin"
    Write-Info "RDP 服务端支持: $($ed.SupportsRdpHost)    RDP 安全/高清已初始化: $(Test-HostInitialized)"
    if ($st -and $st.BackendState -eq 'Running') {
        Write-Ok "Tailscale: 在线    IPv4: $(Get-TailscaleSelfIPv4 $st)    Tailnet: $($st.CurrentTailnet.Name)"
    } else {
        Write-Warn 'Tailscale: 未运行或未登录'
    }
    $h = Get-HostConfig
    if ($h) {
        $share = Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue
        $fw = Get-NetFirewallRule -DisplayName $ShareFirewallRule -ErrorAction SilentlyContinue
        $lu = Get-LocalUser -Name $ShareUser -ErrorAction SilentlyContinue
        Write-Info "本机共享配置: $($h.Path)    共享名: $ShareName    共享账号: $($h.ComputerName)\$($h.ShareUser)"
        Write-Info "SMB 共享存在: $([bool]$share)    EncryptData: $(if ($share) { $share.EncryptData } else { '-' })    防火墙规则存在: $([bool]$fw)    本地账号存在: $([bool]$lu)"
    } else {
        Write-Info '本机共享配置: 未配置（菜单 [6] 配置）'
    }
    $cfg = Load-Config
    Write-Info "已配对设备: $(@($cfg.Peers).Count)    默认对端: $(if ($cfg.DefaultPeer) { $cfg.DefaultPeer } else { '未设置' })"
    foreach ($p in @($cfg.Peers)) {
        if ($p) {
            $onlineText = '未知'
            $live = Find-LivePeer -PeerHostName ([string]$p.HostName) -DNSName ([string]$p.DNSName) -IP ([string]$p.IP)
            if ($live) { $onlineText = if ($live.Online) { '在线' } else { '离线' } }
            Write-Host ("  - {0}  IP={1}  共享={2}  账号={3}  状态={4}  盘符={5}" -f $p.HostName, $p.IP, $p.Share, $p.User, $onlineText, $(if ($p.DriveLetter) { $p.DriveLetter } else { '未记录' }))
        }
    }
    Show-PeerStatusTable $cfg
    $maps = @(Get-SmbMapping -ErrorAction SilentlyContinue)
    if ($maps.Count -gt 0) {
        Write-Info '当前网络驱动器映射：'
        foreach ($m in $maps) { Write-Host ("  {0}  ->  {1}   [{2}]" -f $m.LocalPath, $m.RemotePath, $m.Status) }
    } else {
        Write-Info '当前没有已挂载的网络驱动器。'
    }
    $oldCfg = Join-Path $env:LOCALAPPDATA 'WinRDPAutoConnect\config.json'
    Write-Info "旧版配置存在: $(Test-Path -LiteralPath $oldCfg)（旧版脚本与配置不会被本工具修改）"
}

function Add-TestResult([string]$Name, [bool]$Condition) {
    if ($Condition) { Write-Host "[PASS] $Name" -ForegroundColor Green }
    else { Write-Host "[FAIL] $Name" -ForegroundColor Red; $script:SelfTestFailures++ }
}

function Invoke-SelfTest {
    Write-Title '内置自测（不修改系统设置）'
    $secret = 'Test-Secret-0123456789'
    $enc = Protect-Secret $secret
    $dec = Unprotect-Secret $enc
    Add-TestResult 'DPAPI 加密/解密往返' ($dec -eq $secret)
    Add-TestResult 'DPAPI 密文不是明文' ($enc -ne $secret)

    $fakeHost = [PSCustomObject]@{
        ShareName         = 'TailShare'
        ShareUser         = 'TailShare'
        Password          = 'Abcdefghijklmnopqrstuvwxyz2345'
        ComputerName      = 'TESTPC'
        TailscaleHostName = 'TestPC'
        TailscaleDNS      = 'testpc.example.ts.net'
        TailscaleIP       = '100.64.1.2'
    }
    $code = ConvertTo-PairingCodeFromHost $fakeHost
    $obj = ConvertFrom-PairingCode $code
    Add-TestResult '配对码前缀' ($code.StartsWith('TSF1-'))
    Add-TestResult '配对码往返-主机名' ($obj.n -ceq 'TestPC')
    Add-TestResult '配对码往返-账号' ($obj.u -ceq 'TESTPC\TailShare')
    Add-TestResult '配对码往返-密码' ($obj.p -ceq $fakeHost.Password)
    Add-TestResult '配对码往返-共享名' ($obj.s -ceq 'TailShare')
    $expectedIp = $fakeHost.TailscaleIP
    $liveStatus = Get-TailscaleStatus
    if ($liveStatus -and $liveStatus.BackendState -eq 'Running') {
        $liveSelfIp = Get-TailscaleSelfIPv4 $liveStatus
        if ($liveSelfIp) { $expectedIp = $liveSelfIp }
    }
    Add-TestResult '配对码往返-IP' ($obj.i -ceq $expectedIp)

    $badThrown = $false
    try { ConvertFrom-PairingCode 'NOT-A-CODE' | Out-Null } catch { $badThrown = $true }
    Add-TestResult '非法配对码会被拒绝' $badThrown

    $badThrown = $false
    try { ConvertFrom-PairingCode 'TSF1-@@@@' | Out-Null } catch { $badThrown = $true }
    Add-TestResult '损坏配对码会被拒绝' $badThrown

    Add-TestResult '端口探测失败返回 false' (-not (Test-TcpPort -Target '192.0.2.1' -Port 445 -TimeoutMs 300))

    if ($script:SelfTestFailures -eq 0) {
        Write-Host ''
        Write-Ok '全部内置自测通过。'
        return 0
    } else {
        Write-Host ''
        Write-Err "$($script:SelfTestFailures) 项内置自测失败。"
        return 1
    }
}

# ============================ 主流程入口 ============================
try {
    Ensure-DataDirs

    if ($RawArgs -eq '--check') {
        Show-EnvironmentCheck
        exit 0
    }

    if ($RawArgs -eq '--selftest') {
        $fail = Invoke-SelfTest
        exit $fail
    }

    if ($RawArgs -eq '--help' -or $RawArgs -eq '-h') {
        Write-Title '一键安全远程连接 · 数据互通版'
        Write-Info '双击运行后按菜单操作即可；配置本机共享目录和输入配对码都在菜单中完成。'
        Write-Info '命令行：--check 环境自检；--selftest 内置自测。'
        exit 0
    }

    if ($RawArgs -eq '--setup-rdp') {
        if (-not (Test-IsAdmin)) { Write-Err 'RDP 初始化模式需要管理员权限。'; exit 1 }
        Invoke-HostConfigurationRdp
        exit 0
    }

    if ($RawArgs -eq '--setup-share') {
        try {
            Write-Host '[信息] 正在配置本机共享，请稍候（不要点击或拖动此窗口，否则控制台会暂停）...'
            if (-not (Test-IsAdmin)) { throw '共享配置模式需要管理员权限。' }
            if (-not (Test-Path -LiteralPath $SetupReqPath)) { throw '找不到共享配置请求文件（可能并非由本工具主界面拉起）。' }
            $reqText = [System.IO.File]::ReadAllText($SetupReqPath, [System.Text.Encoding]::UTF8)
            $req = $reqText | ConvertFrom-Json
            $r = Invoke-ShareSetupCore -Path ([string]$req.Path) -OwnerSid ([string]$req.OwnerSid) -RotatePassword:([bool]$req.RotatePassword)
            $resObj = [ordered]@{ ok = $true; path = $r.Path; ip = $r.IP }
            [System.IO.File]::WriteAllText($SetupResPath, ($resObj | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
            Write-Ok "共享配置完成：$($r.Path)  ->  \\$($r.IP)\$ShareName"
            exit 0
        } catch {
            $resObj = [ordered]@{ ok = $false; error = $_.Exception.Message }
            try {
                if (-not (Test-Path -LiteralPath $SetupReqDir)) { New-Item -ItemType Directory -Path $SetupReqDir -Force | Out-Null }
                [System.IO.File]::WriteAllText($SetupResPath, ($resObj | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
            } catch { }
            Write-Err "共享配置失败：$($_.Exception.Message)"
            exit 1
        }
    }

    $isFirstRun = -not (Test-Path -LiteralPath $ConfigPath)
    $initialCfg = Load-Config
    if ($isFirstRun) { Save-Config $initialCfg }

    if ($isFirstRun) {
        Invoke-FirstRunWizard
    }

    $cfgNow = Load-Config
    if ($cfgNow.DefaultPeer) {
        $result = Invoke-AutoConnect
        if ($result -eq 'done') { exit 0 }
    }
    Invoke-MainMenu
    exit 0
} catch {
    Write-Err "运行出错：$($_.Exception.Message)"
    if ($env:WINRDP_DEBUG) { Write-Host $_.ScriptStackTrace -ForegroundColor DarkGray }
    try { Read-Host '按回车退出' } catch { }
    exit 1
}
