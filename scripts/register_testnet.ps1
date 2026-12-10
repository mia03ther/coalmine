# Windows helper: runs the Bittensor Testnet registration script inside WSL Ubuntu
# (bittensor-wallet publishes prebuilt Linux wheels, avoiding native Rust builds on Windows).
param(
    [string]$Wallet = "coalmine_owner"
)

$repoWin = Split-Path -Parent $PSScriptRoot
$repoWsl = (wsl wslpath -a $repoWin).Trim()
Write-Host "Running register_testnet.sh inside WSL ($repoWsl)..." -ForegroundColor Yellow
wsl bash -lc "cd '$repoWsl' && WALLET='$Wallet' bash scripts/register_testnet.sh"
