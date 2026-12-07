# Installs the security-audit skills and the verifier agent into ~/.claude
# (or $env:CLAUDE_CONFIG_DIR when set).
# Usage: ./install.ps1 [-Link] [-Force]
#   -Link   symlink, so git pull updates the skills
#   -Force  replace an existing install; without it an existing one is left alone

param([switch]$Link, [switch]$Force)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path (Join-Path $PSScriptRoot 'plugin/security-audit'))) {
    throw "plugin/security-audit/ not found next to this script. Run it from the repo root."
}

$cfg = if ($env:CLAUDE_CONFIG_DIR) { $env:CLAUDE_CONFIG_DIR } else { Join-Path $HOME '.claude' }
New-Item -ItemType Directory -Force (Join-Path $cfg 'skills'), (Join-Path $cfg 'agents') | Out-Null

function Install-Item($source, $target) {
    if (Test-Path $target) {
        if (-not $Force) { Write-Warning "Exists, left alone: $target (-Force replaces it)"; return }
        Remove-Item -Recurse -Force $target
    }
    if ($Link) {
        # Symlink needs Developer Mode or an elevated shell on Windows.
        New-Item -ItemType SymbolicLink -Path $target -Target $source | Out-Null
        Write-Host "Linked $target -> $source"
    } else {
        Copy-Item -Recurse $source $target
        Write-Host "Copied $target"
    }
}

foreach ($s in 'security-audit', 'security-audit-dast', 'security-audit-fix') {
    Install-Item (Join-Path $PSScriptRoot "plugin/$s") (Join-Path $cfg "skills/$s")
}
Install-Item (Join-Path $PSScriptRoot 'plugin/agents/security-audit-verifier.md') (Join-Path $cfg 'agents/security-audit-verifier.md')

Write-Host ""
Write-Host "Installed to $cfg. Restart Claude Code, then run: /security-audit"
Write-Host "Active scanning and fixes are separate, user-only commands: /security-audit-dast <url>, /security-audit-fix"
