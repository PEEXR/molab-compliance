param(
    [switch]$NoPlugin,
    [switch]$NoDeps,
    [switch]$NoClaude,
    [switch]$Link,
    [string[]]$Target,
    [string]$Ref
)

function Install-MolabCompliance {
    param([bool]$NoPlugin, [bool]$NoDeps, [bool]$NoClaude, [bool]$Link, [string[]]$Target, [string]$Ref)

    # Set inside the function so `irm | iex` does not leave them changed in the caller's session.
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    $plugin = 'molab-compliance'
    $repo = if ($env:MOLAB_COMPLIANCE_REPO) { $env:MOLAB_COMPLIANCE_REPO } else { 'PEEXR/molab-compliance' }
    if (-not $Ref) { $Ref = if ($env:MOLAB_COMPLIANCE_REF) { $env:MOLAB_COMPLIANCE_REF } else { 'main' } }
    $installHome = if ($env:MOLAB_COMPLIANCE_HOME) { $env:MOLAB_COMPLIANCE_HOME } else { Join-Path $HOME '.molab-compliance' }

    function Say([string]$m) { Write-Host "==> $m" }
    function Invoke-Native([scriptblock]$Block) {
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { & $Block } finally { $ErrorActionPreference = $previous }
    }
    function Test-Command([string]$n) { [bool](Get-Command $n -ErrorAction SilentlyContinue) }
    function Update-SessionPath {
        $env:Path = @(
            [Environment]::GetEnvironmentVariable('Path', 'Machine'),
            [Environment]::GetEnvironmentVariable('Path', 'User'),
            $env:Path
        ) -join ';'
    }
    function Find-Python {
        foreach ($c in @('py', 'python3', 'python')) {
            if (Test-Command $c) {
                Invoke-Native { & $c -c 'import sys; sys.exit(sys.version_info < (3, 10))' *> $null }
                if ($LASTEXITCODE -eq 0) { return $c }
            }
        }
        return $null
    }
    function Find-GitBash {
        $candidates = @("$env:ProgramFiles\Git\bin\bash.exe", "${env:ProgramFiles(x86)}\Git\bin\bash.exe", "$env:LOCALAPPDATA\Programs\Git\bin\bash.exe")
        $git = Get-Command git -ErrorAction SilentlyContinue
        if ($git) { $candidates += Join-Path (Split-Path (Split-Path $git.Source)) 'bin\bash.exe' }
        foreach ($c in $candidates) { if ($c -and (Test-Path $c)) { return $c } }
        return $null
    }
    function Install-Package([string]$wingetId, [string]$scoopName) {
        if (Test-Command winget) {
            Say "winget install $wingetId"
            $wingetArgs = @('install', '-e', '--id', $wingetId, '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity')
            if ($wingetId -like 'Python.*') { $wingetArgs += @('--scope', 'user') }
            Invoke-Native { & winget @wingetArgs }
            if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1978335189) { throw "winget failed to install $wingetId (exit $LASTEXITCODE)" }
        }
        elseif (Test-Command scoop) {
            Say "scoop install $scoopName"
            Invoke-Native { & scoop install $scoopName }
        }
        else {
            throw "winget or scoop is required to install $wingetId automatically; install it manually and re-run"
        }
        Update-SessionPath
    }

    if ($PSVersionTable.PSVersion.Major -ge 6 -and -not $IsWindows) {
        throw 'install.ps1 is for Windows; on macOS/Linux use install.sh'
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $py = Find-Python
    if (-not $py) {
        if ($NoDeps) { throw 'Python 3.10+ not found (re-run without -NoDeps to install it)' }
        Install-Package 'Python.Python.3.12' 'python'
        $py = Find-Python
        if (-not $py) { throw 'Python 3.10+ still not found; open a new terminal and re-run' }
    }
    $bash = Find-GitBash
    if (-not $bash -or -not (Test-Command git)) {
        if ($NoDeps) { Write-Warning 'Git for Windows (git + bash) not found; the Claude Code hooks need Git Bash' }
        else {
            Install-Package 'Git.Git' 'git'
            $bash = Find-GitBash
            if (-not $bash) { Write-Warning 'Git Bash still not found; open a new terminal before using the plugin' }
        }
    }
    Say "Dependencies OK (python: $py$(if ($bash) { ", bash: $bash" }))"

    $localCheckout = $PSScriptRoot -and (Test-Path (Join-Path $PSScriptRoot "skills/$plugin/SKILL.md"))
    if ($localCheckout) {
        $srcRoot = $PSScriptRoot
    }
    else {
        if ((Test-Path $installHome) -and -not (Test-Path (Join-Path $installHome "skills/$plugin/SKILL.md"))) {
            throw "$installHome exists and is not a molab-compliance install; set MOLAB_COMPLIANCE_HOME elsewhere"
        }
        Say "Downloading $repo@$Ref"
        $tmp = Join-Path ([IO.Path]::GetTempPath()) "molab-compliance-$([guid]::NewGuid().ToString('N'))"
        New-Item -ItemType Directory -Path $tmp | Out-Null
        $zip = Join-Path $tmp 'src.zip'
        Invoke-WebRequest -UseBasicParsing -Uri "https://codeload.github.com/$repo/zip/$Ref" -OutFile $zip
        Expand-Archive -Path $zip -DestinationPath $tmp
        $extracted = Get-ChildItem -Path $tmp -Directory | Select-Object -First 1
        if (-not $extracted -or -not (Test-Path (Join-Path $extracted.FullName "skills/$plugin/SKILL.md"))) {
            throw "downloaded archive does not contain skills/$plugin"
        }
        if (Test-Path $installHome) { Remove-Item -LiteralPath $installHome -Recurse -Force }
        New-Item -ItemType Directory -Force -Path (Split-Path $installHome) | Out-Null
        Move-Item -LiteralPath $extracted.FullName -Destination $installHome
        Remove-Item -LiteralPath $tmp -Recurse -Force
        $srcRoot = $installHome
    }
    $skillSrc = Join-Path $srcRoot "skills/$plugin"

    $pluginOk = $false
    if (-not $NoPlugin) {
        if (Test-Command claude) {
            $source = if ($localCheckout) { $srcRoot } else { $repo }
            Say "Installing Claude Code plugin from $source"
            Invoke-Native { & claude plugin install $plugin --marketplace $source -y }
            if ($LASTEXITCODE -eq 0) {
                Invoke-Native { & claude plugin update "$plugin@$plugin" *> $null }
                $pluginOk = $true
            }
            else {
                Write-Warning 'one-step install failed; trying marketplace add + install'
                Invoke-Native { & claude plugin marketplace add $source }
                Invoke-Native { & claude plugin install "$plugin@$plugin" }
                if ($LASTEXITCODE -eq 0) { $pluginOk = $true }
                else { Write-Warning "plugin install failed; inside Claude Code run: /plugin marketplace add $repo then /plugin install $plugin@$plugin" }
            }
        }
        else { Write-Warning 'Claude Code CLI not found; skipping the plugin (install Claude Code, then re-run)' }
    }

    if (-not $Target) {
        $Target = @(Join-Path $HOME '.agents/skills')
        if (-not $pluginOk -and -not $NoClaude -and (Test-Path (Join-Path $HOME '.claude'))) {
            $Target += Join-Path $HOME '.claude/skills'
        }
    }
    $srcReal = (Resolve-Path -LiteralPath $skillSrc).ProviderPath.TrimEnd('\', '/')
    foreach ($dir in $Target) {
        $dest = Join-Path $dir $plugin
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $existing = Get-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
        if ($existing -and -not ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            # Never delete the source: -Target at the checkout's own skills\ folder, or at the folder above a
            # checkout named molab-compliance, makes $dest the source itself or one of its parents.
            $destReal = $existing.FullName.TrimEnd('\', '/')
            $sep = [IO.Path]::DirectorySeparatorChar
            if ($srcReal.Equals($destReal, [StringComparison]::OrdinalIgnoreCase) -or
                $srcReal.StartsWith($destReal + $sep, [StringComparison]::OrdinalIgnoreCase)) {
                Say "Skill already in place: $dest (the install source); skipping"
                continue
            }
        }
        if ($existing) {
            if ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint) { $existing.Delete() }
            else { Remove-Item -LiteralPath $dest -Recurse -Force }
        }
        if ($Link) {
            New-Item -ItemType Junction -Path $dest -Target $skillSrc | Out-Null
            Say "Skill installed (junction): $dest"
        }
        else {
            Copy-Item -Recurse -LiteralPath $skillSrc -Destination $dest
            Say "Skill installed (copy): $dest"
        }
    }

    $scripts = Join-Path $skillSrc 'scripts'
    Invoke-Native { & $py (Join-Path $scripts 'audit_project.py') $scripts *> $null }
    if ($LASTEXITCODE -ne 0) { throw 'self-check failed: audit_project.py did not run cleanly' }
    Invoke-Native { '{"tool_name":"Bash","tool_input":{"command":"git status"}}' | & $py (Join-Path $scripts 'pre_exec_guard.py') *> $null }
    if ($LASTEXITCODE -ne 0) { throw "self-check failed: guard blocked a benign command (exit $LASTEXITCODE)" }
    Invoke-Native { '{"tool_name":"Write","tool_input":{"file_path":"x.sh","content":"a\r\nb"}}' | & $py (Join-Path $scripts 'pre_exec_guard.py') *> $null }
    if ($LASTEXITCODE -ne 2) { throw "self-check failed: guard did not block a CRLF shell write (exit $LASTEXITCODE)" }
    Say 'Self-check passed'

    Write-Host ''
    Say 'Done.'
    if ($pluginOk) { Write-Host "    Claude Code: plugin '$plugin' installed (skill + pre-execution guard). Restart Claude Code to load it." }
    Write-Host "    Audit a project: $py `"$scripts\audit_project.py`" <path> --strict"
    $global:LASTEXITCODE = 0
}

Install-MolabCompliance -NoPlugin:$NoPlugin -NoDeps:$NoDeps -NoClaude:$NoClaude -Link:$Link -Target $Target -Ref $Ref
