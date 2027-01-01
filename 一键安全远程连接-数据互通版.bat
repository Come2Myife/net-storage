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
$SetupTmpDir    = Join-Path $DataDir 'tmp'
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
    if (-not (Test-Path -LiteralPath $DataDir))     { New-Item -ItemType Directory -Path $DataDir     -Force | Out-Null }
    if (-not (Test-Path -LiteralPath $RdpDir))      { New-Item -ItemType Directory -Path $RdpDir      -Force | Out-Null }
    if (-not (Test-Path -LiteralPath $SetupTmpDir)) { New-Item -ItemType Directory -Path $SetupTmpDir -Force | Out-Null }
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
            Active   = if ($p.PSObject.Properties.Name -contains 'Active') { [bool]$p.Active } else { $false }
            CurAddr  = if ($p.PSObject.Properties.Name -contains 'CurAddr') { [string]$p.CurAddr } else { '' }
            Relay    = if ($p.PSObject.Properties.Name -contains 'Relay') { [string]$p.Relay } else { '' }
            LastSeen = $p.LastSeen
        }
    }
    return @($list | Sort-Object @{Expression={ -not ($_.Online) }}, @{Expression={ -not ($_.OS -eq 'windows') }}, HostName)
}

function Get-TailscaleInterfaceAlias([string]$SelfIPv4 = '') {
    try {
        if ($SelfIPv4) {
            $ipObj = Get-NetIPAddress -IPAddress $SelfIPv4 -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($ipObj -and $ipObj.InterfaceAlias) { return [string]$ipObj.InterfaceAlias }
        }
        $adapter = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -like '*Tailscale*' -or $_.InterfaceDescription -like '*Tailscale*'
        } | Select-Object -First 1
        if ($adapter -and $adapter.Name) { return [string]$adapter.Name }
    } catch { }
    return ''
}

function Test-IsPrivateLanEndpoint([string]$Endpoint) {
    if ([string]::IsNullOrWhiteSpace($Endpoint)) { return $false }
    $ep = $Endpoint.Trim()
    if ($ep -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)') { return $true }
    if ($ep -match '^\[?(fe80:|fd[0-9a-fA-F]{2}:|fc[0-9a-fA-F]{2}:)') { return $true }
    return $false
}

function Get-PeerRouteLabel {
    param([bool]$Online, [bool]$Active, [string]$CurAddr = '', [string]$Relay = '')
    if (-not $Online) { return '离线' }
    if (-not [string]::IsNullOrWhiteSpace($CurAddr)) {
        if (Test-IsPrivateLanEndpoint $CurAddr) { return "局域网直连 ($CurAddr)" }
        return "P2P直连 ($CurAddr)"
    }
    if (-not [string]::IsNullOrWhiteSpace($Relay)) {
        if ($Active) { return "DERP中继绕行 ($Relay)" }
        return "空闲/默认DERP ($Relay)"
    }
    return '在线(未探测路径)'
}

function Parse-TailscalePingLine([string]$Line) {
    if ([string]::IsNullOrWhiteSpace($Line)) { return $null }
    if ($Line -match 'via\s+DERP\(([^)]+)\)\s+in\s+([^\s,]+)') {
        return [PSCustomObject]@{ Mode = 'DERP'; Target = $Matches[1]; Latency = $Matches[2]; Label = "DERP中继绕行 ($($Matches[1]), $($Matches[2]))" }
    }
    if ($Line -match 'via\s+([^\s]+)\s+in\s+([^\s,]+)') {
        $via = $Matches[1]
        $lat = $Matches[2]
        if (Test-IsPrivateLanEndpoint $via) {
            return [PSCustomObject]@{ Mode = 'LAN'; Target = $via; Latency = $lat; Label = "局域网直连 ($via, $lat)" }
        }
        return [PSCustomObject]@{ Mode = 'Direct'; Target = $via; Latency = $lat; Label = "公网P2P直连 ($via, $lat)" }
    }
    return $null
}

function Test-TailscalePeerRoute([string]$TargetIP) {
    $tsExe = Get-TailscaleExe
    if (-not $tsExe -or [string]::IsNullOrWhiteSpace($TargetIP)) { return $null }
    try {
        $out = @(& $tsExe ping --c=3 --timeout=2s $TargetIP 2>&1 | ForEach-Object { $_.ToString() })
        $parsed = $null
        foreach ($line in $out) {
            $r = Parse-TailscalePingLine $line
            if ($r) { $parsed = $r }
        }
        return $parsed
    } catch {
        return $null
    }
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
        RdpQuality  = 'Fast'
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
            if (-not ($cfg.PSObject.Properties.Name -contains 'RdpQuality') -or [string]::IsNullOrWhiteSpace([string]$cfg.RdpQuality)) {
                if ($cfg.PSObject.Properties.Name -contains 'RdpQuality') { $cfg.RdpQuality = 'Fast' }
                else { $cfg | Add-Member -NotePropertyName RdpQuality -NotePropertyValue 'Fast' }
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
        $oldRdpUser = if ($old.PSObject.Properties.Name -contains 'RdpUsername') { [string]$old.RdpUsername } else { '' }
        $newRdpUser = if ($Entry.PSObject.Properties.Name -contains 'RdpUsername') { [string]$Entry.RdpUsername } else { '' }
        if ([string]::IsNullOrWhiteSpace($newRdpUser) -and -not [string]::IsNullOrWhiteSpace($oldRdpUser)) {
            if ($Entry.PSObject.Properties.Name -contains 'RdpUsername') { $Entry.RdpUsername = $oldRdpUser }
            else { $Entry | Add-Member -NotePropertyName RdpUsername -NotePropertyValue $oldRdpUser }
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
    # 清理不可见字符(BOM/零宽字符)、空白和常见中英文引号
    $s = ([string]$Code) -replace '[\uFEFF\u200B\u200C\u200D\s]', ''
    $s = $s -replace '^["''`\u201C\u201D\u2018\u2019]+|["''`\u201C\u201D\u2018\u2019]+$', ''
    # 容错提取：如果复制时多带了前后说明文字，只要里面包含完整的 TSF1- 配对码即可自动抠出
    if (-not $s.StartsWith('TSF1-') -and $s -match '(TSF1-[A-Za-z0-9_\-=]+)') {
        $s = $Matches[1]
    }
    if (-not $s.StartsWith('TSF1-')) { throw '配对码格式不正确（应以 TSF1- 开头，注意是数字 1 不是字母 I）。' }
    $b64 = $s.Substring(5).Replace('-', '+').Replace('_', '/')
    switch ($b64.Length % 4) {
        2 { $b64 += '==' }
        3 { $b64 += '=' }
        1 { throw '配对码长度不正确（可能复制被截断）。' }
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

function Set-NoteProp($Obj, [string]$Name, $Value) {
    if ($Obj.PSObject.Properties.Name -contains $Name) { $Obj.$Name = $Value }
    else { $Obj | Add-Member -NotePropertyName $Name -NotePropertyValue $Value }
}

function Import-PeerFromCode([string]$Code) {
    $data = ConvertFrom-PairingCode $Code
    $drv = ''
    if ($data.PSObject.Properties.Name -contains 'drv') { $drv = [string]$data.drv }
    $entry = [PSCustomObject]@{
        HostName      = [string]$data.n
        DNSName       = if ($data.PSObject.Properties.Name -contains 'd') { ([string]$data.d).TrimEnd('.') } else { '' }
        IP            = [string]$data.i
        Share         = [string]$data.s
        User          = [string]$data.u
        PasswordEnc   = (Protect-Secret ([string]$data.p))
        DriveLetter   = $drv
        RdpUsername   = ''
        PairedAt      = (Get-Date).ToString('o')
        LastConnected = ''
    }
    $cfg = Load-Config
    Upsert-PeerEntry -Cfg $cfg -Entry $entry
    $cfg.DefaultPeer = $entry.HostName
    Save-Config $cfg
    return $entry
}

function Import-PeerManualInteractive {
    param([string]$PrefilledPassword = '')
    Write-Title '用「28位共享密码」快速配对（免复制长配对码）'
    $peers = @(Get-TailscalePeers)
    $picked = $null
    if ($peers.Count -eq 1) {
        $picked = $peers[0]
        Write-Info "已自动选定唯一的 Tailscale 对端设备：$($picked.HostName) ($($picked.IP))"
    } elseif ($peers.Count -gt 1) {
        Write-Info '请选择要配对的对方电脑：'
        for ($i = 0; $i -lt $peers.Count; $i++) {
            $p = $peers[$i]
            Write-Host ("  [{0}] {1,-24}  IP: {2,-15}  系统: {3}" -f ($i + 1), $p.HostName, $p.IP, $p.OS)
        }
        $sel = Read-Trimmed '请输入序号（直接回车取消）'
        $idx = 0
        if ([int]::TryParse($sel, [ref]$idx) -and $idx -ge 1 -and $idx -le $peers.Count) {
            $picked = $peers[$idx - 1]
        } else { return $null }
    }

    $targetIp   = if ($picked) { [string]$picked.IP } else { Read-Trimmed '请输入对方的 Tailscale IP（如 100.x.y.z）' }
    if ([string]::IsNullOrWhiteSpace($targetIp)) { return $null }
    $targetHost = if ($picked) { [string]$picked.HostName } else { $targetIp }
    $targetDns  = if ($picked) { [string]$picked.DNSName } else { '' }

    $defaultAcct = "$targetHost\$ShareUser"
    $acctInput = Read-Trimmed "请输入对方显示的「共享账号」（如 DESKTOP-XXX\TailShare）[默认 $defaultAcct]"
    $shareAcct = if ([string]::IsNullOrWhiteSpace($acctInput)) { $defaultAcct } else { $acctInput }

    $pass = $PrefilledPassword
    if ([string]::IsNullOrWhiteSpace($pass)) {
        $pass = Read-Trimmed '请输入对方显示的 28 位「共享密码」'
    }
    if ([string]::IsNullOrWhiteSpace($pass)) { Write-Warn '已取消。'; return $null }

    $entry = [PSCustomObject]@{
        HostName      = $targetHost
        DNSName       = $targetDns
        IP            = $targetIp
        Share         = $ShareName
        User          = $shareAcct
        PasswordEnc   = (Protect-Secret $pass)
        DriveLetter   = ''
        RdpUsername   = ''
        PairedAt      = (Get-Date).ToString('o')
        LastConnected = ''
    }
    $cfg = Load-Config
    Upsert-PeerEntry -Cfg $cfg -Entry $entry
    $cfg.DefaultPeer = $entry.HostName
    Save-Config $cfg
    Write-Ok "配对成功：$($entry.HostName)  ->  \\$($entry.IP)\$($entry.Share)  (账号: $shareAcct)"
    return $entry
}

function Read-PairingCodeInteractive {
    Write-Host ''
    Write-Info '方式一：在另一台电脑运行菜单 [5]，复制那段【绿色的 TSF1- 开头长配对码】后粘贴到这里。'
    Write-Info '方式二：如果觉得长配对码不好复制，输入 K 后直接粘贴对方显示的【28位短共享密码】即可配对！'
    $code = Read-Trimmed '请粘贴 TSF1- 配对码（或输入 K 用共享密码配对；直接回车取消）'
    if ([string]::IsNullOrWhiteSpace($code)) { return $null }
    if ($code -match '^[Kk]$') { return (Import-PeerManualInteractive) }

    $clean = (($code -replace '[\uFEFF\u200B\u200C\u200D\s]', '') -replace '^["''`\u201C\u201D\u2018\u2019]+|["''`\u201C\u201D\u2018\u2019]+$', '')
    # 如果用户不小心粘贴了 28 位共享密码（而非 TSF1- 长配对码），直接引导免重复制完成配对
    if ((-not $clean.StartsWith('TSF1-')) -and ($clean -notmatch 'TSF1-') -and ($clean -match '^[A-Za-z0-9]{20,40}$')) {
        Write-Warn "检测到你粘贴的是 $($clean.Length) 位字符（像是【共享密码】，而不是绿色 TSF1- 开头的长配对码）。"
        $usePw = Read-Host '要直接用这串共享密码完成配对吗？(Y=直接配对 / N=取消) [默认 Y]'
        if ([string]::IsNullOrWhiteSpace($usePw) -or $usePw -match '^[Yy]') {
            return (Import-PeerManualInteractive -PrefilledPassword $clean)
        }
        return $null
    }

    try {
        $entry = Import-PeerFromCode -Code $code
        Write-Ok "配对成功：$($entry.HostName)  ->  \\$($entry.IP)\$($entry.Share)"
        return $entry
    } catch {
        $previewLen = [Math]::Min(10, $clean.Length)
        $preview = if ($previewLen -gt 0) { $clean.Substring(0, $previewLen) + '...' } else { '(空)' }
        Write-Err "配对码无效：$($_.Exception.Message)"
        Write-Warn "你刚才粘贴的内容开头为：$preview（总长度 $($clean.Length) 字符）。"
        Write-Info '提示：正确的配对码是以 TSF1-（数字1）开头的约 270~320 字符绿色长串；若容易粘错，可直接输入 K 改用 28 位共享密码配对！'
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
    $charCount = $chars.Length
    $limit = [int]([math]::Floor(256 / $charCount) * $charCount)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $buf = New-Object byte[] 64
    $sb = New-Object System.Text.StringBuilder
    try {
        while ($sb.Length -lt 28) {
            $rng.GetBytes($buf)
            foreach ($b in $buf) {
                if ([int]$b -lt $limit) {
                    [void]$sb.Append($chars[([int]$b % $charCount)])
                    if ($sb.Length -ge 28) { break }
                }
            }
        }
    } finally {
        $rng.Dispose()
    }
    return $sb.ToString()
}

function Set-DenyInteractiveLogon {
    param([Parameter(Mandatory = $true)][string]$AccountSid)
    if ($AccountSid -notmatch '^S-1-[0-9\-]+$') { return $false }
    $sidToken = "*$AccountSid"
    $workDir = Join-Path $env:TEMP ("WinRDPAutoConnectPlus-sec-" + [guid]::NewGuid().ToString('N'))
    $exportInf = Join-Path $workDir 'export.inf'
    $applyInf  = Join-Path $workDir 'apply.inf'
    $sdbPath   = Join-Path $workDir 'apply.sdb'
    try {
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null
        & secedit.exe /export /cfg $exportInf /areas USER_RIGHTS /quiet | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $exportInf)) { return $false }

        $rights = @{
            'SeDenyInteractiveLogonRight'       = @()
            'SeDenyRemoteInteractiveLogonRight' = @()
        }
        $inPriv = $false
        foreach ($line in [System.IO.File]::ReadAllLines($exportInf)) {
            $t = $line.Trim()
            if ($t -match '^\[(.+)\]$') {
                $inPriv = ($Matches[1] -ieq 'Privilege Rights')
                continue
            }
            if ($inPriv -and $t -match '^(SeDenyInteractiveLogonRight|SeDenyRemoteInteractiveLogonRight)\s*=\s*(.*)$') {
                $key = $Matches[1]
                $items = @($Matches[2] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                $rights[$key] = $items
            }
        }
        foreach ($k in @($rights.Keys)) {
            $list = @($rights[$k])
            if (-not ($list | Where-Object { $_ -ieq $sidToken })) {
                $list += $sidToken
            }
            $rights[$k] = $list
        }

        $infLines = @(
            '[Unicode]',
            'Unicode=yes',
            '[Version]',
            'signature="$CHICAGO$"',
            'Revision=1',
            '[Privilege Rights]',
            ("SeDenyInteractiveLogonRight = " + ($rights['SeDenyInteractiveLogonRight'] -join ',')),
            ("SeDenyRemoteInteractiveLogonRight = " + ($rights['SeDenyRemoteInteractiveLogonRight'] -join ','))
        )
        [System.IO.File]::WriteAllLines($applyInf, $infLines, [System.Text.Encoding]::Unicode)
        & secedit.exe /configure /db $sdbPath /cfg $applyInf /areas USER_RIGHTS /quiet | Out-Null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    } finally {
        if (Test-Path -LiteralPath $workDir) { Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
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
        $localUser = New-LocalUser -Name $ShareUser -Password $sec -FullName 'TailShare SMB' -Description 'Tailnet SMB share (WinRDPAutoConnectPlus)' -PasswordNeverExpires -UserMayNotChangePassword
    }

    # 安全加固：在 Windows 登录界面隐藏 TailShare 账号，并禁止本地/RDP 交互式登录（仅允许网络 SMB 登录）
    try {
        Ensure-RegistryValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' $ShareUser 0 'DWord'
    } catch {
        Write-Warn "隐藏登录界面账号时出现提示：$($_.Exception.Message)"
    }
    $shareSid = ''
    try {
        if ($localUser -and $localUser.SID) { $shareSid = [string]$localUser.SID.Value }
        else { $shareSid = (Get-LocalUser -Name $ShareUser -ErrorAction SilentlyContinue).SID.Value }
    } catch { }
    if ($shareSid) {
        if (-not (Set-DenyInteractiveLogon -AccountSid $shareSid)) {
            Write-Warn '配置禁止 TailShare 交互式/RDP 登录策略时未完全生效（不影响 SMB 共享）。'
        }
    }

    $computer = [string]$env:COMPUTERNAME
    $acct = "$computer\$ShareUser"
    # 若切换了共享目录，顺手清理旧目录根上授予给 TailShare 的 ACE，避免权限残留
    if ($existingHost -and $existingHost.Path -and ([string]$existingHost.Path -ine $Path) -and (Test-Path -LiteralPath ([string]$existingHost.Path))) {
        try {
            & icacls.exe ([string]$existingHost.Path) /remove $acct 2>$null | Out-Null
        } catch { }
    }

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

    # 仅允许 Tailscale 虚拟网卡 + CGNAT 源地址访问 445，防止运营商 CGNAT/普通局域网暴露
    $tsAlias = Get-TailscaleInterfaceAlias -SelfIPv4 $ip
    Get-NetFirewallRule -DisplayName $ShareFirewallRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    $fwArgs = @{
        DisplayName   = $ShareFirewallRule
        Group         = 'TailShare'
        Direction     = 'Inbound'
        Action        = 'Allow'
        Protocol      = 'TCP'
        LocalPort     = 445
        RemoteAddress = '100.64.0.0/10'
        Profile       = 'Any'
        Description   = 'Allow SMB only from Tailscale NIC'
    }
    if ($tsAlias) { $fwArgs['InterfaceAlias'] = $tsAlias }
    else { Write-Warn '未定位到 Tailscale 网卡别名，防火墙规则将仅按 100.64.0.0/10 限制。' }
    New-NetFirewallRule @fwArgs | Out-Null

    $tsHost = if ($st.Self -and $st.Self.HostName) { [string]$st.Self.HostName } else { $computer }
    $tsDns  = if ($st.Self -and $st.Self.DNSName) { ([string]$st.Self.DNSName).TrimEnd('.') } else { '' }

    $hostCfg = [ordered]@{
        Version                = 1
        ShareName              = $ShareName
        ShareUser              = $ShareUser
        Password               = $password
        Path                   = $Path
        ComputerName           = $computer
        TailscaleHostName      = $tsHost
        TailscaleDNS           = $tsDns
        TailscaleIP            = $ip
        FirewallRule           = $ShareFirewallRule
        FirewallInterfaceAlias = $tsAlias
        UpdatedAt              = (Get-Date).ToString('o')
    }

    # 先创建并收紧目录 ACL，再写入 host.json，消除短暂明文暴露窗口
    $readSid = ''
    if ($OwnerSid -match '^S-1-[0-9\-]+$') { $readSid = $OwnerSid }
    else { try { $readSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch { } }
    if (-not (Test-Path -LiteralPath $HostDir)) { New-Item -ItemType Directory -Path $HostDir -Force | Out-Null }
    if ($readSid -match '^S-1-[0-9\-]+$') {
        $dirAclOut = @(& icacls.exe $HostDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*${readSid}:(OI)(CI)R" 2>&1 | ForEach-Object { $_.ToString() })
        if ($LASTEXITCODE -ne 0) { Write-Warn "收紧 host 目录访问权限时出现提示：$($dirAclOut -join ' ')" }
    }
    Write-HostConfigFile $hostCfg
    if ($readSid -match '^S-1-[0-9\-]+$') {
        $aclOut = @(& icacls.exe $HostConfigPath /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' "*${readSid}:R" 2>&1 | ForEach-Object { $_.ToString() })
        if ($LASTEXITCODE -ne 0) { Write-Warn "收紧 host.json 访问权限时出现提示：$($aclOut -join ' ')" }
    }

    $verify = Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue
    if (-not $verify) { throw '共享创建后未找到 TailShare 共享。' }

    return [PSCustomObject]@{
        Ok             = $true
        Path           = $Path
        IP             = $ip
        Computer       = $computer
        InterfaceAlias = $tsAlias
        Rotated        = [bool]$RotatePassword
    }
}

function Start-ElevatedSelf([string]$ArgsText, [switch]$Hidden) {
    $envScript = $ScriptPath.Replace("'", "''")
    $envArgs   = $ArgsText.Replace("'", "''")
    $psCmd = "`$env:SCRIPT_PATH = '$envScript'; `$env:SCRIPT_ARGS = '$envArgs'; " +
             "`$code = [System.IO.File]::ReadAllText(`$env:SCRIPT_PATH, [System.Text.Encoding]::UTF8); " +
             "`$marker = '#__PS_' + 'START__'; `$idx = `$code.IndexOf(`$marker); " +
             "if (`$idx -lt 0) { exit 1 }; & ([scriptblock]::Create(`$code.Substring(`$idx)))"
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($psCmd))
    $spArgs = @{
        FilePath     = 'powershell.exe'
        ArgumentList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded)
        Verb         = 'RunAs'
        PassThru     = $true
        Wait         = $true
    }
    if ($Hidden) { $spArgs['WindowStyle'] = 'Hidden' }
    return (Start-Process @spArgs)
}

function Request-ShareSetup {
    param([Parameter(Mandatory = $true)][string]$Path, [switch]$RotatePassword)
    Ensure-DataDirs
    $ownerSid = ''
    try { $ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch { }
    $runId = [guid]::NewGuid().ToString('N')
    $reqPath = Join-Path $SetupTmpDir "setup-req-$runId.json"
    $resPath = Join-Path $SetupTmpDir "setup-res-$runId.json"
    $req = [ordered]@{
        Path           = $Path
        OwnerSid       = $ownerSid
        RotatePassword = [bool]$RotatePassword
        ResultPath     = $resPath
    }
    [System.IO.File]::WriteAllText($reqPath, ($req | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))

    Write-Info '正在请求管理员权限（请在 UAC 窗口中点「是」，随后等待自动完成）...'
    $b64Req = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($reqPath))
    try {
        try {
            # 直接以 PowerShell -EncodedCommand 提权：不经 cmd.exe，免疫路径特殊字符与 UAC 切换管理员账号
            $null = Start-ElevatedSelf -ArgsText "--setup-share-b64 $b64Req" -Hidden
        } catch {
            Write-Err '未获得管理员权限（UAC 被取消或失败），本机共享未修改。'
            return $null
        }
        if (-not (Test-Path -LiteralPath $resPath)) {
            Write-Err '管理员配置进程未返回结果，本机共享未确认配置成功。'
            return $null
        }
        try {
            $res = [System.IO.File]::ReadAllText($resPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
        } catch {
            Write-Err '无法解析管理员配置结果。'
            return $null
        }
        if (-not $res.ok) {
            Write-Err ("共享配置失败：" + [string]$res.error)
            return $null
        }
        return $res
    } finally {
        Remove-Item -LiteralPath $reqPath -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $resPath -Force -ErrorAction SilentlyContinue
    }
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
    Write-Title '本机配对信息（在另一台电脑上粘贴使用）'
    Write-Host ''
    Write-Host '  【方式一：长配对码（以 TSF1- 开头，数字 1 不是字母 I）】' -ForegroundColor Yellow
    Write-Host "  $code" -ForegroundColor Green
    Write-Host ''
    Write-Host '  【方式二：如果长配对码不好复制，另一台输入 K 后填下面两项即可】' -ForegroundColor Yellow
    Write-Info "共享账号: $($h.ComputerName)\$($h.ShareUser)"
    Write-Info "共享密码: $($h.Password)"
    Write-Info "共享目录: $($h.Path)    远程路径: \\$($h.TailscaleIP)\$($h.ShareName)"
    try {
        Set-Clipboard -Value $code
        Write-Ok '长配对码（TSF1- 开头）已自动复制到剪贴板。'
    } catch {
        Write-Warn '未能自动复制到剪贴板，请手动选中上面的绿色 TSF1- 配对码，或在另一台输入 K 直接填共享密码。'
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
    $text = [string]$Output
    if ($text -match '(?:System error|系统错误|错误|code|status)\s*:?\s*1219\b|Multiple connections to a server|不允许一个用户使用一个以上用户名') {
        return '同一台服务器已有使用其他账号的连接。请断开该服务器上的所有旧共享盘，然后重新运行本工具。'
    }
    if ($text -match '(?:System error|系统错误|错误|code|status)\s*:?\s*1326\b|logon failure|unknown user name or bad password|用户名或密码不正确|登录失败') {
        return '用户名或密码错误：对端可能重置了共享密码/配对码，请在对端重新显示配对码并在这里重新导入。'
    }
    if ($text -match '(?:System error|系统错误|错误|code|status)\s*:?\s*1272\b|1223\b|被取消|canceled by the user') {
        return '连接被取消或受组策略限制：请确认对端开启了共享，且对端共享账号密码正确。'
    }
    if ($text -match '(?:System error|系统错误|错误|code|status)\s*:?\s*85\b|local device name is already in use|本地设备名已在使用') {
        return '目标盘符已被占用：请先在菜单 [7] 断开冲突盘符后重试。'
    }
    if ($text -match '(?:System error|系统错误|错误|code|status)\s*:?\s*53\b|network path was not found|找不到网络路径') {
        return '找不到网络路径：请确认对端在线、Tailscale 正常、445 端口可达。'
    }
    if ($text -match '(?:System error|系统错误|错误|code|status)\s*:?\s*67\b|network name cannot be found|找不到网络名') {
        return '找不到共享名 TailShare：对端尚未配置共享目录，或共享被删除。'
    }
    if ($text -match '(?:System error|系统错误|错误|code|status)\s*:?\s*(1231|1232|51)\b|network location cannot be reached|无法访问网络位置') {
        return '网络不可达：请检查 Tailscale 连接、对端防火墙和网络。'
    }
    if ($text -match '(?:System error|系统错误|错误|code|status)\s*:?\s*5\b|Access is denied|拒绝访问') {
        return '拒绝访问：共享账号无权限，或对端配对码已更新，请重新导入新配对码。'
    }
    return '请根据下方系统返回信息排查；如是密码/配对码问题，请在对端重新生成配对码并重新导入。'
}

function Remove-SmbMappingSafe($Mapping) {
    if (-not $Mapping) { return $false }
    $lp = [string]$Mapping.LocalPath
    $rp = [string]$Mapping.RemotePath
    try {
        if (-not [string]::IsNullOrWhiteSpace($lp)) {
            Remove-SmbMapping -LocalPath $lp -Force -UpdateProfile -ErrorAction Stop
            return $true
        } elseif (-not [string]::IsNullOrWhiteSpace($rp)) {
            Remove-SmbMapping -RemotePath $rp -Force -UpdateProfile -ErrorAction Stop
            return $true
        }
    } catch { }
    $target = if (-not [string]::IsNullOrWhiteSpace($lp)) { $lp } else { $rp }
    if (-not [string]::IsNullOrWhiteSpace($target)) {
        & net.exe use $target /delete /y 2>$null | Out-Null
        return ($LASTEXITCODE -eq 0)
    }
    return $false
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
    $routeHint = if ($live) { Get-PeerRouteLabel -Online $live.Online -Active $live.Active -CurAddr $live.CurAddr -Relay $live.Relay } else { '' }
    $routeSuffix = if ($routeHint) { "  ·  路径：$routeHint" } else { '' }
    Write-Info "正在连接 $($entry.HostName) ($ip)  ·  Tailscale 状态：$stateText$routeSuffix ..."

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

    $unc = "\\$ip\$($entry.Share)"
    $allMaps = @(Get-SmbMapping -ErrorAction SilentlyContinue)
    $existingWithDrive = $allMaps | Where-Object {
        $_.RemotePath -and ([string]$_.RemotePath) -ieq $unc -and -not [string]::IsNullOrWhiteSpace([string]$_.LocalPath)
    } | Select-Object -First 1

    # 若同一共享已正常挂载且可访问，直接复用，避免中断正在进行的文件传输
    if ($existingWithDrive) {
        $reuseDrive = ([string]$existingWithDrive.LocalPath).Trim()
        if ($reuseDrive -match '^[A-Za-z]:$' -and ([string]$existingWithDrive.Status -ieq 'OK') -and (Test-Path -LiteralPath ($reuseDrive + '\'))) {
            Set-NoteProp $entry 'IP' $ip
            Set-NoteProp $entry 'DriveLetter' $reuseDrive
            Set-NoteProp $entry 'LastConnected' (Get-Date).ToString('o')
            if ($live -and $live.DNSName) { Set-NoteProp $entry 'DNSName' $live.DNSName }
            Upsert-PeerEntry -Cfg $cfg -Entry $entry
            Save-Config $cfg
            if (-not $NoOpen) {
                try { Start-Process -FilePath ($reuseDrive + '\') } catch { }
            }
            return [PSCustomObject]@{ Drive = $reuseDrive; Path = ($reuseDrive + '\'); Unc = $unc; IP = $ip; Reused = $true }
        }
    }

    try {
        $plain = Unprotect-Secret -Value ([string]$entry.PasswordEnc)
    } catch {
        throw '本机保存的配对凭据无法解密（可能配置来自其他 Windows 用户）。请重新输入对方的新配对码。'
    }

    $drive = if ($existingWithDrive -and ([string]$existingWithDrive.LocalPath) -match '^[A-Za-z]:$') {
        ([string]$existingWithDrive.LocalPath).ToUpper()
    } else {
        Get-FreeDriveLetter -Preferred ([string]$entry.DriveLetter)
    }
    if ($drive -notmatch '^[A-Za-z]:$') { $drive = $drive + ':' }

    $ok = $false
    $output = ''
    for ($attempt = 0; $attempt -lt 2 -and -not $ok; $attempt++) {
        # 清理同 UNC 的失效或无盘符映射，不把空 LocalPath 覆盖进 $drive
        $staleMaps = @(Get-SmbMapping -ErrorAction SilentlyContinue | Where-Object { $_.RemotePath -and ([string]$_.RemotePath) -ieq $unc })
        foreach ($sm in $staleMaps) {
            if (-not [string]::IsNullOrWhiteSpace([string]$sm.LocalPath) -and ([string]$sm.LocalPath) -match '^[A-Za-z]:$') {
                $drive = ([string]$sm.LocalPath).ToUpper()
            }
            Remove-SmbMappingSafe $sm | Out-Null
        }

        try {
            # 使用原生 New-SmbMapping（CIM/WMI）：密码不经外部命令行参数传递；非持久化避免离线重启卡顿资源管理器
            New-SmbMapping -LocalPath $drive -RemotePath $unc -UserName ([string]$entry.User) -Password $plain -Persistent $false -ErrorAction Stop | Out-Null
            $ok = $true
            break
        } catch {
            $output = $_.Exception.Message
            if ($attempt -eq 0 -and $output -match '(?:System error|系统错误|错误|code|status)\s*:?\s*1219\b|Multiple connections to a server|不允许一个用户使用一个以上用户名') {
                # 同一服务器存在其它账号或无盘符会话时，全部安全清理（含无盘符 IPC$/UNC）后重试一次
                foreach ($m in @(Get-SmbMapping -ErrorAction SilentlyContinue)) {
                    if ($m.RemotePath -and ([string]$m.RemotePath) -like "\\$ip\*") {
                        Remove-SmbMappingSafe $m | Out-Null
                    }
                }
                Start-Sleep -Milliseconds 400
                continue
            }
            break
        }
    }
    if (-not $ok) {
        $hint = Get-SmbShareHint $output
        throw ("挂载共享盘失败：$hint`n系统返回：$($output.Trim())")
    }

    Start-Sleep -Milliseconds 250
    Set-NoteProp $entry 'IP' $ip
    Set-NoteProp $entry 'DriveLetter' $drive
    Set-NoteProp $entry 'LastConnected' (Get-Date).ToString('o')
    if ($live -and $live.DNSName) { Set-NoteProp $entry 'DNSName' $live.DNSName }
    Upsert-PeerEntry -Cfg $cfg -Entry $entry
    Save-Config $cfg

    if (-not $NoOpen) {
        try { Start-Process -FilePath ($drive + '\') } catch { }
    }
    return [PSCustomObject]@{ Drive = $drive; Path = ($drive + '\'); Unc = $unc; IP = $ip; Reused = $false }
}

function Disconnect-PeerShareInteractive {
    $cfg = Load-Config
    $mappings = @(Get-SmbMapping -ErrorAction SilentlyContinue | Where-Object { $_.RemotePath -and ([string]$_.RemotePath).StartsWith('\\') })
    Write-Title '断开已挂载的共享盘'
    if ($mappings.Count -eq 0) { Write-Info '当前没有已挂载的远端共享盘。'; return }
    for ($i = 0; $i -lt $mappings.Count; $i++) {
        $m = $mappings[$i]
        $lpLabel = if ([string]::IsNullOrWhiteSpace([string]$m.LocalPath)) { '(无盘符)' } else { [string]$m.LocalPath }
        Write-Host ("  [{0}] {1}  ->  {2}   状态: {3}" -f ($i + 1), $lpLabel, $m.RemotePath, $m.Status)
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
        $label = if ([string]::IsNullOrWhiteSpace($local)) { [string]$m.RemotePath } else { $local }
        if (Remove-SmbMappingSafe $m) {
            Write-Ok "已断开 $label  ($($m.RemotePath))"
            if (-not [string]::IsNullOrWhiteSpace($local)) {
                foreach ($p in @($cfg.Peers)) {
                    if ($p -and ([string]$p.DriveLetter) -ieq $local) { $p.DriveLetter = '' }
                }
            }
        } else {
            Write-Warn "断开 $label 失败，可能仍被文件占用；请关闭占用该盘的程序后重试。"
        }
    }
    Save-Config $cfg
}

# ------------------------------ RDP 远程桌面（稳定防断连 + 极速流畅优先） ------------------------------

function Test-RdpClientTcpStable {
    try {
        $clientPolicy = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\Client' -ErrorAction SilentlyContinue
        return ($null -ne $clientPolicy -and $clientPolicy.fClientDisableUDP -eq 1)
    } catch {
        return $false
    }
}

function Test-HostInitialized {
    try {
        $tsReg = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop
        $rdpTcp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop
        $policyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
        $policy = if (Test-Path $policyPath) { Get-ItemProperty $policyPath -ErrorAction SilentlyContinue } else { $null }
        $rdpOn      = ($tsReg.fDenyTSConnections -eq 0)
        $nlaOn      = ($rdpTcp.UserAuthentication -eq 1) -and ($rdpTcp.SecurityLayer -eq 2)
        $tcpStable  = (Test-RdpClientTcpStable) -and ($policy -and $policy.SelectTransport -eq 1)
        $smoothEnc  = ($policy -and $policy.AVC444ModePreferred -eq 0 -and $policy.MaxCompressionLevel -eq 3)
        return ($rdpOn -and $nlaOn -and $tcpStable -and $smoothEnc)
    } catch {
        return $false
    }
}

function Ensure-RegistryValue([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

function Invoke-HostConfigurationRdp {
    Write-Title '本机远程桌面 (RDP) 稳定防断连与极速流畅配置'
    $ed = Get-WindowsEditionInfo
    Write-Info "本机名称: $($ed.ComputerName)"
    Write-Info "系统版本: $($ed.OSPrefix) $($ed.EditionID) ($($ed.DisplayVersion), Build $($ed.Build))"

    $policyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    # 无论专业版还是家庭版，都关闭客户端 RDP UDP，根治 Tailscale/DERP 高延迟下 UDP 崩断(0x80004005 / Reason 267)
    Ensure-RegistryValue "$policyPath\Client" 'fClientDisableUDP' 1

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

        Write-Info '2/4 配置极速流畅策略（纯 TCP 防断连 + AVC 4:2:0 硬件编码 + 最高带宽压缩 + 稳态 30FPS）...'
        Ensure-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations' 'DWMFRAMEINTERVAL' 33
        Ensure-RegistryValue $policyPath 'AVC444ModePreferred' 0
        Ensure-RegistryValue $policyPath 'AVCHardwareEncodePreferred' 1
        Ensure-RegistryValue $policyPath 'bEnumerateHWBeforeSW' 1
        Ensure-RegistryValue $policyPath 'SelectTransport' 1
        Ensure-RegistryValue $policyPath 'ColorDepth' 3
        Ensure-RegistryValue $policyPath 'fEnableVirtualizedGraphics' 1
        Ensure-RegistryValue $policyPath 'MaxCompressionLevel' 3
        Write-Ok '极速流畅 + 防断连策略已完成（低带宽高压缩，操作更跟手）。'

        Write-Info '3/4 收紧 RDP 防火墙并放行 Tailscale P2P 打洞端口 (UDP 41641)...'
        try {
            Get-NetFirewallRule -Name 'RemoteDesktop-UserMode-In-TCP','RemoteDesktop-UserMode-In-UDP' -ErrorAction SilentlyContinue |
                Disable-NetFirewallRule -ErrorAction SilentlyContinue
            $ruleNames = @(
                'WinRDP-Secure-Tailscale-TCP',
                'WinRDP-Secure-Tailscale-UDP',
                'WinRDP-Secure-PrivateLAN-TCP',
                'WinRDP-Secure-PrivateLAN-UDP',
                'WinRDP-Tailscale-P2P-UDP'
            )
            foreach ($rn in $ruleNames) {
                Get-NetFirewallRule -DisplayName $rn -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            }
            # 不再死绑 Tailscale 网卡别名，避免 Tailscale 升级/重建网卡后 3389 被误拦截；仍严格限定仅 100.64.0.0/10 可访问
            New-NetFirewallRule -DisplayName 'WinRDP-Secure-Tailscale-TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 3389 -RemoteAddress '100.64.0.0/10' -Profile Any | Out-Null
            New-NetFirewallRule -DisplayName 'WinRDP-Secure-Tailscale-UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 3389 -RemoteAddress '100.64.0.0/10' -Profile Any | Out-Null
            New-NetFirewallRule -DisplayName 'WinRDP-Secure-PrivateLAN-TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 3389 -RemoteAddress 'LocalSubnet' -Profile Private,Domain | Out-Null
            New-NetFirewallRule -DisplayName 'WinRDP-Secure-PrivateLAN-UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 3389 -RemoteAddress 'LocalSubnet' -Profile Private,Domain | Out-Null
            New-NetFirewallRule -DisplayName 'WinRDP-Tailscale-P2P-UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 41641 -Profile Any | Out-Null
            Write-Ok '防火墙配置完成（3389 仅限 Tailscale/私有局域网，已放行 UDP 41641 助力直连）。'
        } catch {
            Write-Warn "防火墙规则设置出现提示：$($_.Exception.Message)"
        }
    } else {
        Write-Warn "检测到本机是家庭版 ($($ed.EditionID))，不支持作为 Windows RDP 被控端。"
        Write-Warn '本机已开启客户端纯 TCP 防断连优化，可稳定流畅连接另一台专业版电脑。'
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
        # 配置 Tailscale 永久绕过系统代理（如 SoCloud/v2rayN），不影响浏览器和其他软件正常走代理
        Write-Info '配置 Tailscale 服务永久绕过系统代理（仅作用于 Tailscale，不影响代理访问外网）...'
        try {
            $svcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tailscale'
            if (Test-Path $svcKey) {
                $envVals = @('NO_PROXY=*', 'no_proxy=*', 'HTTP_PROXY=', 'HTTPS_PROXY=', 'http_proxy=', 'https_proxy=')
                New-ItemProperty -Path $svcKey -Name 'Environment' -Value $envVals -PropertyType MultiString -Force | Out-Null
            }
            $inetKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
            if (Test-Path $inetKey) {
                $curOverride = [string](Get-ItemProperty -Path $inetKey -Name 'ProxyOverride' -ErrorAction SilentlyContinue).ProxyOverride
                $parts = @($curOverride -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
                foreach ($add in @('100.*', '*.tailscale.com', '*.ts.net')) {
                    if ($parts -notcontains $add) { $parts += $add }
                }
                Set-ItemProperty -Path $inetKey -Name 'ProxyOverride' -Value ($parts -join ';') -ErrorAction SilentlyContinue
            }
            Restart-Service -Name 'Tailscale' -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
            Write-Ok '已配置 Tailscale 绕过系统代理并重启 Tailscale 服务。'
        } catch {
            Write-Warn "配置 Tailscale 绕过代理时出现提示：$($_.Exception.Message)"
        }

        $st = Get-TailscaleStatus
        if (-not $st -or $st.BackendState -ne 'Running') {
            Write-Warn 'Tailscale 尚未登录。请在接下来的浏览器窗口中登录你的账号（两台电脑必须登录同一个账号）。'
            try { Start-Process -FilePath $tsExe -ArgumentList 'up' -NoNewWindow -Wait } catch { Write-Warn '请手动点击右下角任务栏的 Tailscale 图标完成登录。' }
        } else {
            Write-Ok "Tailscale 已在线！本机安全内网 IP: $(Get-TailscaleSelfIPv4 $st)"
        }
    }

    Write-Host ''
    Write-Ok '远程桌面（RDP）稳定防断连 + 极速流畅优化已完成！'
    Write-Warn '注意：1) 建议在【两台电脑】都执行一次菜单 [8]，并重启远程桌面服务/重启电脑让服务端压缩策略完全生效。'
    Write-Warn '      2) 客户端防断连策略（关闭 RDP UDP）会立即生效，现在直接连接即可体验更稳更流畅的效果。'
    Write-Host ''
}

function Invoke-ElevatedRdpSetup {
    Write-Info '正在请求管理员权限以完成 RDP 稳定防断连与极速流畅配置...'
    try {
        $proc = Start-ElevatedSelf -ArgsText '--setup-rdp'
        return ($proc.ExitCode -eq 0)
    } catch {
        Write-Err '未获得管理员权限，无法自动修改系统设置。'
        return $false
    }
}

function Get-RdpQualityLabel([string]$Quality) {
    switch ($Quality) {
        'Balanced' { return '均衡清晰 (1600x900 · 16位色 · 关特效)' }
        'HD'       { return '高清全屏 (原生分辨率 · 32位色 · 全特效)' }
        default    { return '极速流畅 (1366x768缩放铺满 · 16位色 · 最低延迟)' }
    }
}

function Build-HdRdpFile {
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [string]$Username = '',
        [string]$Quality = 'Fast',
        [bool]$HasSavedCred = $true
    )
    Ensure-DataDirs
    $safeName = ($TargetHost -replace '[^a-zA-Z0-9\.\-_]', '_')
    $rdpPath = Join-Path $RdpDir "$safeName.rdp"

    $promptCred = if ($HasSavedCred) { 0 } else { 1 }
    if ($Quality -eq 'HD') {
        $screenMode = 2
        $width      = 1920
        $height     = 1080
        $bpp        = 32
        $connType   = 7
        $netAuto    = 1
        $bwAuto     = 1
        $noWall     = 0
        $compDesk   = 1
        $noDrag     = 0
        $noAnim     = 0
        $noTheme    = 0
        $videoMod   = 1
        $audioMod   = 0
        $dynRes     = 1
    } elseif ($Quality -eq 'Balanced') {
        $screenMode = 1
        $width      = 1600
        $height     = 900
        $bpp        = 16
        $connType   = 3
        $netAuto    = 0
        $bwAuto     = 0
        $noWall     = 1
        $compDesk   = 0
        $noDrag     = 1
        $noAnim     = 1
        $noTheme    = 1
        $videoMod   = 0
        $audioMod   = 2
        $dynRes     = 0
    } else {
        # Fast（默认）：低像素量 + 16位高彩 + 保留ClearType字体清晰 + 关闭一切冗余动画/壁纸/音频占用
        $screenMode = 1
        $width      = 1366
        $height     = 768
        $bpp        = 16
        $connType   = 2
        $netAuto    = 0
        $bwAuto     = 0
        $noWall     = 1
        $compDesk   = 0
        $noDrag     = 1
        $noAnim     = 1
        $noTheme    = 1
        $videoMod   = 0
        $audioMod   = 2
        $dynRes     = 0
    }

    $lines = @(
        "full address:s:$TargetHost",
        "prompt for credentials:i:$promptCred",
        "administrative session:i:0",
        "screen mode id:i:$screenMode",
        "winposstr:s:0,3,0,0,$width,$height",
        "use multimon:i:0",
        "desktopwidth:i:$width",
        "desktopheight:i:$height",
        "session bpp:i:$bpp",
        "compression:i:1",
        "keyboardhook:i:2",
        "audiocapturemode:i:0",
        "videoplaybackmode:i:$videoMod",
        "connection type:i:$connType",
        "networkautodetect:i:$netAuto",
        "bandwidthautodetect:i:$bwAuto",
        "displayconnectionbar:i:1",
        "enableworkspacereconnect:i:0",
        "disable wallpaper:i:$noWall",
        "allow font smoothing:i:1",
        "allow desktop composition:i:$compDesk",
        "disable full window drag:i:$noDrag",
        "disable menu anims:i:$noAnim",
        "disable themes:i:$noTheme",
        "disable cursor setting:i:0",
        "bitmapcachepersistenable:i:1",
        "audiomode:i:$audioMod",
        "redirectprinters:i:0",
        "redirectcomports:i:0",
        "redirectsmartcards:i:0",
        "redirectwebauthn:i:1",
        "redirectclipboard:i:1",
        "redirectposdevices:i:0",
        "autoreconnection enabled:i:1",
        "authentication level:i:0",
        "promptcredentialonce:i:1",
        "negotiate security layer:i:1",
        "enablecredsspsupport:i:1",
        "smart sizing:i:1",
        "dynamic resolution:i:$dynRes"
    )
    if (-not [string]::IsNullOrWhiteSpace($Username)) { $lines += "username:s:$Username" }
    [System.IO.File]::WriteAllLines($rdpPath, $lines, [System.Text.Encoding]::Unicode)
    return $rdpPath
}

function Parse-CmdkeyUsername([string]$CmdkeyOutput) {
    if ([string]::IsNullOrWhiteSpace($CmdkeyOutput)) { return '' }
    foreach ($line in ($CmdkeyOutput -split "`r?`n")) {
        if ($line -match '^\s*(?:User|用户)\s*[:：]\s*(.+?)\s*$') {
            $u = $Matches[1].Trim()
            if (-not [string]::IsNullOrWhiteSpace($u)) { return $u }
        }
    }
    return ''
}

function Clear-RdpCredentialInteractive {
    $cfg = Load-Config
    $t = Resolve-DefaultRdpTarget
    $defaultHost = if ($t) { $t.TargetHost } else { '' }
    Write-Title '清除/重设远程桌面 (RDP) 登录凭据'
    $prompt = if ($defaultHost) { "请输入要清除凭据的目标 IP/主机名 [默认 $defaultHost，输入 Q 取消]" } else { '请输入要清除凭据的目标 IP/主机名（输入 Q 取消）' }
    $target = Read-Trimmed $prompt
    if ($target -match '^[Qq]$') { return }
    if ([string]::IsNullOrWhiteSpace($target)) { $target = $defaultHost }
    if ([string]::IsNullOrWhiteSpace($target)) { Write-Warn '未指定目标，已取消。'; return }
    & cmdkey.exe /delete:"TERMSRV/$target" 2>$null | Out-Null
    if ($cfg.RdpTarget -and [string]$cfg.RdpTarget.TargetHost -eq $target) {
        $cfg.RdpTarget.Username = ''
    }
    foreach ($p in @($cfg.Peers)) {
        if ($p -and (([string]$p.IP -eq $target) -or ([string]$p.HostName -ieq $target))) {
            Set-NoteProp $p 'RdpUsername' ''
        }
    }
    Save-Config $cfg
    Write-Ok "已清除目标 [$target] 的 RDP 凭据缓存，下次连接将重新提示输入用户名和密码。"
}

function Save-WindowsGenericCredential {
    param(
        [Parameter(Mandatory = $true)][string]$TargetName,
        [Parameter(Mandatory = $true)][string]$UserName,
        [Parameter(Mandatory = $true)][string]$Secret
    )
    if (-not ('WinRDPAutoConnectPlus.WinCredNative' -as [type])) {
        $cs = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace WinRDPAutoConnectPlus {
    public static class WinCredNative {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CREDENTIAL {
            public uint Flags;
            public uint Type;
            public string TargetName;
            public string Comment;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
            public uint CredentialBlobSize;
            public IntPtr CredentialBlob;
            public uint Persist;
            public uint AttributeCount;
            public IntPtr Attributes;
            public string TargetAlias;
            public string UserName;
        }

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CredWrite(ref CREDENTIAL userCredential, uint flags);

        public static bool WriteGeneric(string target, string user, string secret) {
            byte[] bytes = Encoding.Unicode.GetBytes(secret);
            IntPtr blob = Marshal.AllocCoTaskMem(bytes.Length);
            try {
                Marshal.Copy(bytes, 0, blob, bytes.Length);
                CREDENTIAL cred = new CREDENTIAL();
                cred.Type = 1;
                cred.TargetName = target;
                cred.UserName = user;
                cred.CredentialBlobSize = (uint)bytes.Length;
                cred.CredentialBlob = blob;
                cred.Persist = 3;
                return CredWrite(ref cred, 0);
            } finally {
                if (blob != IntPtr.Zero) {
                    for (int i = 0; i < bytes.Length; i++) {
                        Marshal.WriteByte(blob, i, 0);
                    }
                    Marshal.FreeCoTaskMem(blob);
                }
            }
        }
    }
}
'@
        Add-Type -TypeDefinition $cs -ErrorAction Stop
    }
    return [WinRDPAutoConnectPlus.WinCredNative]::WriteGeneric($TargetName, $UserName, $Secret)
}

function Ensure-SavedCredential([string]$TargetHost, [string]$DefaultUser) {
    $cmdkeyList = (& cmdkey.exe /list:"TERMSRV/$TargetHost" 2>$null) -join "`n"
    if ($cmdkeyList -match 'TERMSRV/') {
        $existingUser = Parse-CmdkeyUsername $cmdkeyList
        $resolvedUser = if (-not [string]::IsNullOrWhiteSpace($existingUser)) { $existingUser } else { $DefaultUser }
        return [PSCustomObject]@{ User = [string]$resolvedUser; HasSaved = $true }
    }

    Write-Host ''
    Write-Info "首次连接目标 [$TargetHost]，建议将登录凭据加密保存到 Windows 凭据管理器（脚本不存明文密码）。"
    Write-Warn '用户名说明：本地账号直接填用户名（如 Administrator）；微软账号请填 MicrosoftAccount\你的邮箱'
    $saveChoice = Read-Host '是否保存凭据以便下次免输密码一键直连？(Y=保存 / N=每次手动输入) [默认 Y]'
    if ([string]::IsNullOrWhiteSpace($saveChoice) -or $saveChoice -match '^[Yy]') {
        $userPrompt = if ($DefaultUser) { "请输入对方电脑的 Windows 用户名 [默认 $DefaultUser]" } else { '请输入对方电脑的 Windows 用户名' }
        $user = Read-Trimmed $userPrompt
        if ([string]::IsNullOrWhiteSpace($user)) { $user = $DefaultUser }
        if ([string]::IsNullOrWhiteSpace($user)) { return [PSCustomObject]@{ User = ''; HasSaved = $false } }
        $secPass = Read-Host '请输入对方电脑的 Windows 登录密码（输入时隐藏）' -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPass)
        $saved = $false
        try {
            $plainPass = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
            if (-not [string]::IsNullOrEmpty($plainPass)) {
                # 直接调用 Windows CredWriteW API，不经 cmdkey 命令行传明文密码
                $saved = Save-WindowsGenericCredential -TargetName "TERMSRV/$TargetHost" -UserName $user -Secret $plainPass
                if ($saved) {
                    Write-Ok '已将登录凭据加密保存至 Windows 凭据管理器。'
                } else {
                    Write-Warn '写入 Windows 凭据管理器未成功，本次连接时请手动输入密码。'
                }
            }
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            $plainPass = $null
        }
        return [PSCustomObject]@{ User = [string]$user; HasSaved = [bool]$saved }
    }
    return [PSCustomObject]@{ User = [string]$DefaultUser; HasSaved = $false }
}

function Start-RdpConnect([string]$TargetHost, [string]$DisplayName, [string]$Username) {
    Write-Info "正在检查到 $DisplayName ($TargetHost) 的远程桌面 (3389) 连通性..."

    # 1. 若尚未关闭本机 RDP UDP（Tailscale/DERP 断连元凶），立即提示一键修复
    if (-not (Test-RdpClientTcpStable)) {
        Write-Warn '检测到本机尚未启用「纯 TCP 防断连优化」(fClientDisableUDP=1)，在 Tailscale 中继/跨网环境下极易导致 RDP 握手失败或断开。'
        $fixNow = Read-Host '是否立即自动应用防断连 + 极速流畅优化（需要一次管理员权限）？[默认 Y]'
        if ([string]::IsNullOrWhiteSpace($fixNow) -or $fixNow -match '^[Yy]') {
            Invoke-RdpSetupInteractive
        }
    }

    # 2. 探测 Tailscale 路径（若为 100.x.y.z）
    if ($TargetHost -match '^100\.\d+\.\d+\.\d+$') {
        $probe = Test-TailscalePeerRoute -TargetIP $TargetHost
        if ($probe) {
            if ($probe.Mode -eq 'DERP') {
                Write-Warn "当前网络路径：$($probe.Label)（走中继延迟偏高，已自动用极速低带宽模式减少卡顿）"
            } else {
                Write-Ok "当前网络路径：$($probe.Label)"
            }
        }
    }

    # 3. 端口预检（允许慢网最多 4 秒重试 2 次）
    $portOk = $false
    for ($attempt = 0; $attempt -lt 2 -and -not $portOk; $attempt++) {
        $portOk = Test-TcpPort -Target $TargetHost -Port 3389 -TimeoutMs 4000
        if (-not $portOk) { Start-Sleep -Milliseconds 600 }
    }
    if (-not $portOk) {
        Write-Err "无法连接到 $DisplayName ($TargetHost) 的 3389 端口！"
        Write-Warn '排查建议：'
        Write-Warn '  1) 确认对方电脑已开机、未休眠，且 Tailscale 在线；'
        Write-Warn '  2) 在对方电脑上运行本脚本的菜单 [8]，确保已开启远程桌面与防火墙放行；'
        Write-Warn '  3) 若两台电脑在同一局域网，可在菜单 [2]/[4] 改用对方局域网 IP（如 192.168.x.x）直连。'
        return
    }

    $credInfo = Ensure-SavedCredential -TargetHost $TargetHost -DefaultUser $Username
    $usedUser = [string]$credInfo.User
    $hasSaved = [bool]$credInfo.HasSaved

    $cfg = Load-Config
    $quality = if ($cfg.RdpQuality) { [string]$cfg.RdpQuality } else { 'Fast' }
    $cfg.RdpTarget = [PSCustomObject]@{
        TargetHost  = $TargetHost
        DisplayName = $DisplayName
        Username    = $usedUser
    }
    # 按设备保存 RdpUsername，避免多设备切换时串用用户名
    $matchedPeer = Get-PeerEntry $cfg $DisplayName
    if (-not $matchedPeer) { $matchedPeer = Get-PeerEntry $cfg $TargetHost }
    if ($matchedPeer -and -not [string]::IsNullOrWhiteSpace($usedUser)) {
        if ($matchedPeer.PSObject.Properties.Name -contains 'RdpUsername') { $matchedPeer.RdpUsername = $usedUser }
        else { $matchedPeer | Add-Member -NotePropertyName RdpUsername -NotePropertyValue $usedUser }
        Upsert-PeerEntry -Cfg $cfg -Entry $matchedPeer
    }
    Save-Config $cfg

    $rdpFile = Build-HdRdpFile -TargetHost $TargetHost -Username $usedUser -Quality $quality -HasSavedCred $hasSaved
    Write-Host ''
    Write-Ok "正在启动远程桌面：$DisplayName ($TargetHost)  ·  用户：$(if ($usedUser) { $usedUser } else { '连接时输入' })"
    Write-Info "当前流畅档位：$(Get-RdpQualityLabel $quality)（菜单 [F] 可随时切换；若提示密码错请用菜单 [X] 清除密码重输）"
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
            if ($peer.PSObject.Properties.Name -contains 'RdpUsername' -and -not [string]::IsNullOrWhiteSpace([string]$peer.RdpUsername)) {
                $u = [string]$peer.RdpUsername
            } elseif ($cfg.RdpTarget -and (([string]$cfg.RdpTarget.TargetHost -eq $ip) -or ([string]$cfg.RdpTarget.DisplayName -ieq [string]$peer.HostName))) {
                $u = [string]$cfg.RdpTarget.Username
            }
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
            $state = if ($live) { Get-PeerRouteLabel -Online $live.Online -Active $live.Active -CurAddr $live.CurAddr -Relay $live.Relay } else { '不在设备列表中' }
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
    $mounted = $false
    try {
        $r = Mount-PeerShare -PeerName ([string]$peer.HostName)
        $mounted = $true
        Write-Ok "共享盘已挂载：$($r.Path)  ->  $($r.Unc)"
        Write-Info '在资源管理器中打开该盘后：上传 = 把本地文件复制进去；下载 = 从该盘复制到本地。'
    } catch {
        Write-Err $_.Exception.Message
        if ($AlsoRdp) { Write-Warn '共享盘挂载失败，但仍继续为你打开远程桌面...' }
    }
    if ($AlsoRdp) {
        $t = Resolve-DefaultRdpTarget
        if ($t) { Start-RdpConnect -TargetHost $t.TargetHost -DisplayName $t.DisplayName -Username $t.Username }
        else { Select-PeerForRdp }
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
        $hasKey = $false
        try { $hasKey = [Console]::KeyAvailable } catch { break }
        if ($hasKey) {
            $key = [Console]::ReadKey($true)
            if ($key.Key -eq 'M') { $toMenu = $true; break }
            elseif ($key.Key -eq 'R') { $alsoRdp = $true; break }
            elseif ($key.Key -eq 'Enter') { break }
        }
        Start-Sleep -Milliseconds 100
    }
    if ($toMenu) { return 'menu' }
    $mountOk = $false
    try {
        $r = Mount-PeerShare -PeerName ([string]$peer.HostName)
        $mountOk = $true
        Write-Ok "共享盘已挂载：$($r.Path)  ->  $($r.Unc)"
        Write-Info '上传 = 把本地文件复制到该盘；下载 = 从该盘复制到本地。'
    } catch {
        Write-Err $_.Exception.Message
        if ($alsoRdp) { Write-Warn '共享盘挂载失败，但仍继续为你打开远程桌面...' }
    }
    if ($alsoRdp) {
        $t = Resolve-DefaultRdpTarget
        if ($t) { Start-RdpConnect -TargetHost $t.TargetHost -DisplayName $t.DisplayName -Username $t.Username }
        else { Select-PeerForRdp }
    }
    if ($mountOk -or $alsoRdp) {
        Start-Sleep -Seconds 1
        return 'done'
    }
    Read-Host '按回车返回主菜单'
    return 'menu'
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
        $menuCfg = Load-Config
        $curQual = if ($menuCfg.RdpQuality) { [string]$menuCfg.RdpQuality } else { 'Fast' }
        Write-Host ''
        Write-Host '  [1] 一键挂载并打开对方共享盘（默认对端）' -ForegroundColor Green
        Write-Host '  [2] 打开远程桌面（RDP，默认对端 · 极速流畅）' -ForegroundColor Cyan
        Write-Host '  [3] 挂载共享盘 + 同时打开远程桌面' -ForegroundColor Cyan
        Write-Host '  [4] 切换默认对端 / 输入新配对码' -ForegroundColor White
        Write-Host '  [5] 显示本机配对码（给另一台电脑粘贴）' -ForegroundColor Yellow
        Write-Host '  [6] 配置/更改本机共享目录（保留配对码）' -ForegroundColor Yellow
        Write-Host '  [7] 断开已挂载的共享盘' -ForegroundColor White
        Write-Host '  [8] 初始化/修复远程桌面连接与流畅优化（关UDP防断连+低带宽，管理员）' -ForegroundColor Green
        Write-Host '  [9] 重置本机共享密码（旧配对码失效）' -ForegroundColor Yellow
        Write-Host "  [F] 切换远程桌面流畅档位（当前：$(Get-RdpQualityLabel $curQual)）" -ForegroundColor Cyan
        Write-Host '  [X] 清除/重设远程桌面登录密码缓存' -ForegroundColor Yellow
        Write-Host '  [R] 环境自检' -ForegroundColor DarkGray
        Write-Host '  [Q] 退出' -ForegroundColor DarkGray
        Write-Host ''
        $choice = Read-Trimmed '请输入选项并回车'
        if ($null -eq $choice) { return }
        if ([string]::IsNullOrWhiteSpace($choice)) { continue }
        if ($choice -match '^[Qq]$') { return }
        if ($choice -match '^[Rr]$') { Show-EnvironmentCheck; Read-Host '按回车返回主菜单'; continue }
        if ($choice -match '^[Ff]$') {
            $nextQual = switch ($curQual) {
                'Fast'     { 'Balanced' }
                'Balanced' { 'HD' }
                default    { 'Fast' }
            }
            $menuCfg.RdpQuality = $nextQual
            Save-Config $menuCfg
            Write-Ok "远程桌面流畅档位已切换为：$(Get-RdpQualityLabel $nextQual)"
            Start-Sleep -Milliseconds 900
            continue
        }
        if ($choice -match '^[Xx]$') { Clear-RdpCredentialInteractive; Read-Host '按回车返回主菜单'; continue }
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
    $chkCfg = Load-Config
    $chkQual = if ($chkCfg.RdpQuality) { [string]$chkCfg.RdpQuality } else { 'Fast' }
    Write-Title '数据互通版环境自检'
    Write-Info "本机: $($ed.ComputerName)    系统: $($ed.OSPrefix) $($ed.EditionID) ($($ed.DisplayVersion), Build $($ed.Build))"
    Write-Info "当前进程管理员: $isAdmin"
    Write-Info "RDP 服务端支持: $($ed.SupportsRdpHost)    RDP 稳定流畅已初始化: $(Test-HostInitialized)    客户端防UDP断连: $(Test-RdpClientTcpStable)"
    Write-Info "RDP 默认流畅档位: $(Get-RdpQualityLabel $chkQual)"
    if ($st -and $st.BackendState -eq 'Running') {
        Write-Ok "Tailscale: 在线    IPv4: $(Get-TailscaleSelfIPv4 $st)    Tailnet: $($st.CurrentTailnet.Name)"
    } else {
        Write-Warn 'Tailscale: 未运行或未登录'
    }
    $h = Get-HostConfig
    if ($h) {
        $shareExists = $false
        $encryptText = '-'
        if ($isAdmin) {
            $share = Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue
            $shareExists = [bool]$share
            $encryptText = if ($share) { [string]$share.EncryptData } else { '-' }
        } else {
            # 非管理员无法访问 MSFT_SmbShare，使用 Win32_Share 准确判断共享是否存在
            $w32Share = Get-CimInstance -ClassName Win32_Share -Filter "Name='$ShareName'" -ErrorAction SilentlyContinue
            $shareExists = [bool]$w32Share
            $encryptText = if ($w32Share) { '需管理员查看' } else { '-' }
        }
        $fw = Get-NetFirewallRule -DisplayName $ShareFirewallRule -ErrorAction SilentlyContinue
        $fwIf = ''
        if ($fw) {
            try {
                $ifFilter = $fw | Get-NetFirewallInterfaceFilter -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($ifFilter -and $ifFilter.InterfaceAlias) { $fwIf = ($ifFilter.InterfaceAlias -join ',') }
            } catch { }
        }
        $lu = Get-LocalUser -Name $ShareUser -ErrorAction SilentlyContinue
        Write-Info "本机共享配置: $($h.Path)    共享名: $ShareName    共享账号: $($h.ComputerName)\$($h.ShareUser)"
        Write-Info "SMB 共享存在: $shareExists    EncryptData: $encryptText    防火墙规则存在: $([bool]$fw)$(if ($fwIf) { " (网卡:$fwIf)" })    本地账号存在: $([bool]$lu)"
    } else {
        Write-Info '本机共享配置: 未配置（菜单 [6] 配置）'
    }
    $cfg = Load-Config
    Write-Info "已配对设备: $(@($cfg.Peers).Count)    默认对端: $(if ($cfg.DefaultPeer) { $cfg.DefaultPeer } else { '未设置' })"
    foreach ($p in @($cfg.Peers)) {
        if ($p) {
            $onlineText = '未知'
            $routeText = ''
            $live = Find-LivePeer -PeerHostName ([string]$p.HostName) -DNSName ([string]$p.DNSName) -IP ([string]$p.IP)
            if ($live) {
                $onlineText = if ($live.Online) { '在线' } else { '离线' }
                if ($live.Online) {
                    $probe = Test-TailscalePeerRoute -TargetIP ([string]$live.IP)
                    $routeText = if ($probe) { $probe.Label } else { Get-PeerRouteLabel -Online $live.Online -Active $live.Active -CurAddr $live.CurAddr -Relay $live.Relay }
                }
            }
            $routePart = if ($routeText) { "  路径=$routeText" } else { '' }
            Write-Host ("  - {0}  IP={1}  共享={2}  账号={3}  状态={4}{5}  盘符={6}" -f $p.HostName, $p.IP, $p.Share, $p.User, $onlineText, $routePart, $(if ($p.DriveLetter) { $p.DriveLetter } else { '未记录' }))
            if ($routeText -match 'DERP') {
                Write-Warn "    检测到对端 $($p.HostName) 正在走 DERP 中继绕行：请检查代理软件 TUN 是否放行 100.64.0.0/10，或考虑开启 IPv6 / 国内自建 DERP。"
            }
        }
    }
    Show-PeerStatusTable $cfg
    $maps = @(Get-SmbMapping -ErrorAction SilentlyContinue)
    if ($maps.Count -gt 0) {
        Write-Info '当前网络驱动器映射：'
        foreach ($m in $maps) {
            $lpText = if ([string]::IsNullOrWhiteSpace([string]$m.LocalPath)) { '(无盘符)' } else { [string]$m.LocalPath }
            Write-Host ("  {0}  ->  {1}   [{2}]" -f $lpText, $m.RemotePath, $m.Status)
        }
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

    $noisyObj = ConvertFrom-PairingCode ("微信转发 配对码：" + [char]0x201C + "`r`n  $code  `r`n" + [char]0x201D + "请查收")
    Add-TestResult '带前后杂文字与换行的配对码可自动提取' ($noisyObj -and $noisyObj.n -ceq 'TestPC')

    Add-TestResult '端口探测失败返回 false' (-not (Test-TcpPort -Target '192.0.2.1' -Port 445 -TimeoutMs 300))

    $pw = New-SharePassword
    Add-TestResult '共享密码长度28且仅含合法字符' ($pw.Length -eq 28 -and $pw -match '^[A-Za-z0-9]{28}$')

    Add-TestResult 'SMB错误提示不因IP含5/53误判' ((Get-SmbShareHint 'Connect \\100.64.5.53\TailShare failed unexpectedly') -notmatch '拒绝访问|找不到网络路径')
    Add-TestResult 'SMB错误提示正确识别错误5' ((Get-SmbShareHint '发生系统错误 5。 拒绝访问。') -match '拒绝访问')
    Add-TestResult 'SMB错误提示正确识别1219' ((Get-SmbShareHint '不允许一个用户使用一个以上用户名与服务器或共享资源的多重连接') -match '同一台服务器')

    $pLan  = Parse-TailscalePingLine 'pong from PC-B (100.64.0.2) via 192.168.1.20:41641 in 1ms'
    $pWan  = Parse-TailscalePingLine 'pong from PC-B (100.64.0.2) via 203.0.113.8:41641 in 24ms'
    $pDerp = Parse-TailscalePingLine 'pong from PC-B (100.64.0.2) via DERP(hkg) in 68ms'
    Add-TestResult 'Tailscale路由解析-局域网直连' ($pLan -and $pLan.Mode -eq 'LAN')
    Add-TestResult 'Tailscale路由解析-公网P2P直连' ($pWan -and $pWan.Mode -eq 'Direct')
    Add-TestResult 'Tailscale路由解析-DERP中继' ($pDerp -and $pDerp.Mode -eq 'DERP' -and $pDerp.Target -eq 'hkg')

    Add-TestResult '凭据用户名解析-英文' ((Parse-CmdkeyUsername "    Target: Domain:target=TERMSRV/100.103.22.47`n    User: 曾德杭") -ceq '曾德杭')
    Add-TestResult '凭据用户名解析-中文' ((Parse-CmdkeyUsername "    目标: Domain:target=TERMSRV/100.103.22.47`n    用户: MicrosoftAccount\test@example.com") -ceq 'MicrosoftAccount\test@example.com')

    $testRdp = Build-HdRdpFile -TargetHost '100.64.0.99' -Username 'TestUser' -Quality 'Fast' -HasSavedCred $true
    $testRdpText = [System.IO.File]::ReadAllText($testRdp, [System.Text.Encoding]::Unicode)
    Remove-Item -LiteralPath $testRdp -Force -ErrorAction SilentlyContinue
    Add-TestResult '极速流畅RDP配置包含16位色/关壁纸/文字平滑/低认证阻断' (
        $testRdpText -match 'session bpp:i:16' -and
        $testRdpText -match 'disable wallpaper:i:1' -and
        $testRdpText -match 'disable full window drag:i:1' -and
        $testRdpText -match 'allow font smoothing:i:1' -and
        $testRdpText -match 'authentication level:i:0' -and
        $testRdpText -match 'username:s:TestUser'
    )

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

    if ($RawArgs -eq '--setup-share' -or $RawArgs -like '--setup-share-b64 *') {
        $activeReqPath = $SetupReqPath
        $activeResPath = $SetupResPath
        try {
            if ($RawArgs -like '--setup-share-b64 *') {
                $b64 = $RawArgs.Substring('--setup-share-b64 '.Length).Trim()
                $activeReqPath = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))
            }
            Write-Host '[信息] 正在配置本机共享，请稍候（不要点击或拖动此窗口，否则控制台会暂停）...'
            if (-not (Test-IsAdmin)) { throw '共享配置模式需要管理员权限。' }
            if (-not (Test-Path -LiteralPath $activeReqPath)) { throw '找不到共享配置请求文件（可能并非由本工具主界面拉起）。' }
            $reqText = [System.IO.File]::ReadAllText($activeReqPath, [System.Text.Encoding]::UTF8)
            $req = $reqText | ConvertFrom-Json
            if ($req.PSObject.Properties.Name -contains 'ResultPath' -and -not [string]::IsNullOrWhiteSpace([string]$req.ResultPath)) {
                $activeResPath = [string]$req.ResultPath
            }
            $r = Invoke-ShareSetupCore -Path ([string]$req.Path) -OwnerSid ([string]$req.OwnerSid) -RotatePassword:([bool]$req.RotatePassword)
            $resObj = [ordered]@{ ok = $true; path = $r.Path; ip = $r.IP; interfaceAlias = $r.InterfaceAlias }
            $resDir = Split-Path -Parent $activeResPath
            if ($resDir -and -not (Test-Path -LiteralPath $resDir)) { New-Item -ItemType Directory -Path $resDir -Force | Out-Null }
            [System.IO.File]::WriteAllText($activeResPath, ($resObj | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
            Write-Ok "共享配置完成：$($r.Path)  ->  \\$($r.IP)\$ShareName"
            exit 0
        } catch {
            $resObj = [ordered]@{ ok = $false; error = $_.Exception.Message }
            try {
                $resDir = Split-Path -Parent $activeResPath
                if ($resDir -and -not (Test-Path -LiteralPath $resDir)) { New-Item -ItemType Directory -Path $resDir -Force | Out-Null }
                [System.IO.File]::WriteAllText($activeResPath, ($resObj | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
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
