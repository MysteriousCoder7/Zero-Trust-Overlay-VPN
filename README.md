## Project Structure

```
zero-trust-vpn-python/
├── common/
│   ├── __init__.py
│   ├── types.py        # Dataclasses 
│   └── crypto.py       # Ed25519 + ChaCha20-Poly1305 + SecureChannel
├── controller/
│   ├── auth.py         # TCP auth server (challenge-response, cert issuance)
│   ├── policy.py       # Zero-trust policy engine (default-deny)
│   └── main.py         # Entry point: TCP server + Flask HTTP API
├── node/
│   ├── tunnel.py       # Node agent: peer tunnels + encrypted channels
│   └── main.py         # Entry point: argparse, auth, action dispatch
├── api/
│   └── main.py         # Web API: Flask + Flask-SocketIO
├── frontend/           # React frontend (unchanged)
├── requirements.txt
├── start.sh / stop.sh / run-node.sh
└── README.md
```

---

## Prerequisites

```bash
pip install -r requirements.txt
```

---

## Running

### Controller
```bash
python -m controller.main --port 9001 --http-port 9002
```

### Node Services (each in a separate terminal)
```bash
python -m node.main --service backend  --port 5002 --action listen
python -m node.main --service database --port 5003 --action demo
```

### Connect frontend → backend
```bash
python -m node.main --service frontend --port 5001 \
    --action connect --target backend --target-addr localhost:5002
```

### Web UI
```bash
python -m api.main        # → http://localhost:8080
```

---

## Security Model 

- **Identity**: Ed25519 keypair per node; NodeID = SHA-256(pubkey)
- **Auth**: Challenge-response (sign random nonce with private key)
- **Certs**: 2-minute lifetime, signed by controller's Ed25519 key
- **Policy**: Default-deny; explicit allow rules required
- **Encryption**: ChaCha20-Poly1305 AEAD on all tunnel data

---

## Key Implementation Notes


**WebSocket → Socket.IO**: Frontend should use `socket.io-client` and listen for
`"log"` and `"message_update"` events instead of raw WebSocket frames.

