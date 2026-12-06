# System-Check-detect-ac

Forensic Windows anti-cheat scanner (`C++20` + WebView2 + YARA) with a local operator panel (`Node.js` + `Express`).

## Quick Start

1. **Install panel dependencies & start the server**:
   ```powershell
   cd panel
   npm install
   node server.js
   ```
   Open `http://localhost:3000/panel`.

2. **Build a game variant** (requires MSVC Build Tools + `xmake`):
   ```powershell
   xmake config -m release -p windows -a x64 --game=fivem --builddir=build/intermediate/fivem -y
   xmake -y
   ```
   Supported games: `fivem`, `minecraft`, `roblox`, `cs`, `rust`, `fortnite`, `cod`, `dayz`, `siege`, `gmod`, `freefire`.

3. **Run Smoke Test**:
   ```powershell
   node tools/panel_smoke_test.js
   ```
