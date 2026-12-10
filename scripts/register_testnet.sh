#!/usr/bin/env bash
# Helper script to create wallets and register Coalmine on Bittensor Testnet.
# Requires bittensor-cli (`pip install bittensor-cli`).
set -euo pipefail

WALLET="${WALLET:-coalmine_owner}"
NETWORK="test"

echo "==> Step 1: Create coldkey + validator/miner hotkeys (skip if already present)"
btcli wallet new_coldkey --wallet.name "$WALLET" --no_password || true
btcli wallet new_hotkey  --wallet.name "$WALLET" --wallet.hotkey validator || true
btcli wallet new_hotkey  --wallet.name "$WALLET" --wallet.hotkey miner || true

echo "==> Step 2: Check testnet balance (get test TAO from Bittensor Discord #testnet-faucet)"
btcli wallet balance --wallet.name "$WALLET" --subtensor.network "$NETWORK"

read -rp "Proceed to register a new subnet on testnet? [y/N] " yn
if [[ "${yn,,}" == "y" ]]; then
  btcli subnet create --wallet.name "$WALLET" --subtensor.network "$NETWORK"
  read -rp "Enter the newly created NetUID: " NETUID
  echo "==> Registering validator & miner hotkeys on NetUID $NETUID"
  btcli subnet register --netuid "$NETUID" --wallet.name "$WALLET" --wallet.hotkey validator --subtensor.network "$NETWORK"
  btcli subnet register --netuid "$NETUID" --wallet.name "$WALLET" --wallet.hotkey miner --subtensor.network "$NETWORK"
  echo "==> Done! Start neurons with:"
  echo "  python neurons/miner.py --netuid $NETUID --subtensor.network test --wallet.name $WALLET --wallet.hotkey miner --axon.port 8091"
  echo "  python neurons/validator.py --netuid $NETUID --subtensor.network test --wallet.name $WALLET --wallet.hotkey validator"
fi
