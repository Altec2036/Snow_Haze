/*
 * recon_server.js — WebSocket relay for SmartIO recon
 *
 * Runs on the Windows operator machine. Receives real-time logs
 * and final report from the recon payload running on the iPhone.
 *
 * Usage:
 *   node recon_server.js
 *
 * Then point Safari on the iPhone to:
 *   http://<YOUR_WINDOWS_IP>:9090/
 *
 * Dependencies:
 *   npm install ws
 *
 * The server also serves a minimal status page on HTTP :9090
 * so you can verify connectivity before running the exploit.
 */

const http = require("http");
const { WebSocketServer } = require("ws");
const fs = require("fs");
const path = require("path");
const os = require("os");

const PORT = 9090;

// ── Collect local IPs for the banner ──
function getLocalIPs() {
    const nets = os.networkInterfaces();
    const ips = [];
    for (const name of Object.keys(nets)) {
        for (const net of nets[name]) {
            if (net.family === "IPv4" && !net.internal) {
                ips.push({ iface: name, addr: net.address });
            }
        }
    }
    return ips;
}

// ── HTTP server (serves connectivity check page) ──
const server = http.createServer((req, res) => {
    if (req.url === "/" || req.url === "/index.html") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SmartIO Recon Relay</title>
  <style>
    body { font-family: monospace; background: #111; color: #0f0; padding: 20px; }
    h1 { color: #0f0; font-size: 18px; }
    .ok { color: #0f0; }
    .info { color: #888; }
    pre { white-space: pre-wrap; word-break: break-all; }
    #log { max-height: 70vh; overflow-y: auto; border: 1px solid #333; padding: 10px; }
  </style>
</head>
<body>
  <h1>SmartIO Recon — Relay Active</h1>
  <p class="ok">WebSocket endpoint: ws://${req.headers.host}</p>
  <p class="info">Waiting for recon payload connection...</p>
  <div id="log"></div>
  <script>
    const ws = new WebSocket("ws://" + location.host);
    const logEl = document.getElementById("log");
    ws.onmessage = (e) => {
      const data = JSON.parse(e.data);
      const line = document.createElement("pre");
      if (data.type === "report") {
        line.style.color = "#ff0";
        line.textContent = "REPORT: " + JSON.stringify(data.data, null, 2);
      } else {
        line.textContent = data.msg || JSON.stringify(data);
      }
      logEl.appendChild(line);
      logEl.scrollTop = logEl.scrollHeight;
    };
    ws.onopen = () => {
      const p = document.createElement("pre");
      p.style.color = "#0ff";
      p.textContent = "[relay] Connected as monitor";
      logEl.appendChild(p);
    };
  </script>
</body>
</html>`);
        return;
    }

    if (req.url === "/status") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ready", clients: wss.clients.size }));
        return;
    }

    res.writeHead(404);
    res.end("Not found");
});

// ── WebSocket server ──
const wss = new WebSocketServer({ server });

let reportLog = [];

wss.on("connection", (socket, req) => {
    const addr = req.socket.remoteAddress;
    console.log(`[+] Client connected: ${addr}`);

    socket.on("message", (raw) => {
        let data;
        try { data = JSON.parse(raw); } catch (e) {
            console.log(`[raw] ${raw}`);
            return;
        }

        if (data.type === "log") {
            console.log(data.msg);
        } else if (data.type === "report") {
            console.log("\n╔════════════════════════════════════════╗");
            console.log("║          RECON REPORT RECEIVED          ║");
            console.log("╚════════════════════════════════════════╝\n");
            console.log(JSON.stringify(data.data, null, 2));

            // Save to file
            const fname = `recon_report_${Date.now()}.json`;
            const fpath = path.join(__dirname, fname);
            fs.writeFileSync(fpath, JSON.stringify(data.data, null, 2));
            console.log(`\nReport saved to: ${fpath}`);

            reportLog.push(data.data);
        }

        // Broadcast to all connected clients (including monitor page)
        for (const client of wss.clients) {
            if (client !== socket && client.readyState === 1) {
                client.send(raw.toString());
            }
        }
    });

    socket.on("close", () => {
        console.log(`[-] Client disconnected: ${addr}`);
    });
});

// ── Start ──
server.listen(PORT, "0.0.0.0", () => {
    console.log("╔════════════════════════════════════════════════╗");
    console.log("║  SmartIO Recon — WebSocket Relay Server        ║");
    console.log("╠════════════════════════════════════════════════╣");
    console.log(`║  Listening on port ${PORT}                         ║`);
    console.log("╠════════════════════════════════════════════════╣");

    const ips = getLocalIPs();
    for (const { iface, addr } of ips) {
        console.log(`║  ${iface}: ws://${addr}:${PORT}`);
    }
    console.log("╠════════════════════════════════════════════════╣");
    console.log("║  In smartio_recon.js, set:                     ║");
    console.log(`║    WS_URL = "ws://<IP>:${PORT}"                   ║`);
    console.log("║                                                ║");
    console.log("║  Monitor page: http://<IP>:9090/               ║");
    console.log("╚════════════════════════════════════════════════╝");
});
