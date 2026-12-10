#!/usr/bin/env bash
# Helper script to create wallets and register Coalmine on Bittensor Testnet.
# Works with bittensor-cli v11+ (`pip install bittensor-cli`).
set -euo pipefail

BTCLI="${BTCLI:-$(command -v btcli || true)}"
if [[ -z "$BTCLI" || "$("$BTCLI" --version 2>&1 || true)" == *"btpd"* ]]; then
  for cand in "$HOME/btcli11-venv/bin/btcli" "$HOME/.local/bin/btcli"; do
    [[ -x "$cand" ]] && BTCLI="$cand" && break
  done
fi
[[ -x "$BTCLI" ]] || { echo "Error: Bittensor btcli not found. Install with: pip install bittensor-cli"; exit 1; }

WALLET="${WALLET:-coalmine_owner}"
NETWORK="test"

echo "==> Using $BTCLI ($("$BTCLI" --version))"
echo "==> Step 1: Create coldkey + validator/miner hotkeys (skip if already present)"
[[ -f "$HOME/.bittensor/wallets/$WALLET/coldkeypub.txt" ]] || "$BTCLI" wallet new-coldkey --wallet "$WALLET" --n-words 12 --no-password
[[ -f "$HOME/.bittensor/wallets/$WALLET/hotkeys/validator" ]] || "$BTCLI" wallet new-hotkey --wallet "$WALLET" --wallet-hotkey validator --n-words 12
[[ -f "$HOME/.bittensor/wallets/$WALLET/hotkeys/miner" ]] || "$BTCLI" wallet new-hotkey --wallet "$WALLET" --wallet-hotkey miner --n-words 12

echo "==> Step 2: Check testnet balance (get test TAO from Bittensor Discord #testnet-faucet)"
"$BTCLI" wallet balance --wallet "$WALLET" --network "$NETWORK"

read -rp "Proceed to register a new subnet on testnet? [y/N] " yn
if [[ "${yn,,}" == "y" ]]; then
  "$BTCLI" subnet create --wallet "$WALLET" --network "$NETWORK"
  read -rp "Enter the newly created NetUID: " NETUID
  echo "==> Registering validator & miner hotkeys on NetUID $NETUID"
  "$BTCLI" subnet register --netuid "$NETUID" --wallet "$WALLET" --wallet-hotkey validator --network "$NETWORK"
  "$BTCLI" subnet register --netuid "$NETUID" --wallet "$WALLET" --wallet-hotkey miner --network "$NETWORK"
  echo "==> Done! Start neurons with:"
  echo "  python neurons/miner.py --netuid $NETUID --subtensor.network test --wallet.name $WALLET --wallet.hotkey miner --axon.port 8091"
  echo "  python neurons/validator.py --netuid $NETUID --subtensor.network test --wallet.name $WALLET --wallet.hotkey validator"
fi
