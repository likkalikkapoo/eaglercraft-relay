# Eaglercraft 26.2 Relay
Node.js WebSocket relay for Eaglercraft 26.2 Java-server traffic and Eaglercraft 1.8 LAN signaling. LAN world traffic remains peer-to-peer over WebRTC.

## Render
Create a Web Service from this repository. Runtime: Node. Build command: `npm install`. Start command: `npm start`. Health check path: `/health`.
Set `RELAY_PUBLIC=1` for open relay access. Keep `RELAY_ALLOW_PRIVATE=0`; private network destinations must remain blocked.
The relay supports `/minecraft?target=host:port`, `/lan/host`, and `/lan/join?code=...`. Use the Render HTTPS hostname with `wss://`.
This repository does not include the standalone Eaglercraft client HTML file; the service is a relay endpoint, not a playable client website.
