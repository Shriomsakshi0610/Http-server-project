#!/usr/bin/env bash
cd "$(dirname "$0")"
python3 -m pip install -q -r requirements.txt
python3 certs.py
python3 server.py & SERVER=$!
sleep 2
python3 test_security.py
echo "Server running at https://localhost:8443 (Ctrl+C to stop)"
wait $SERVER
