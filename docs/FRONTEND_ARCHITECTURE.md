# Frontend Architecture — detect-scanner

How the UI in this tree actually reaches a screen, where every network call goes,
and how the build is wired to the local panel instead of `detect.ac`.

---

## 1. The stack, top to bottom

```
detect-fivem.exe  (native Win32, x64, requires Administrator)
│
├─ main.cpp  wWinMain
│   ├─ protection::Initialize()
│   ├─ IsUserAnAdmin()            → message box + exit when not elevated
│   ├─ webview_ui::ensure_local_panel()   ← starts panel/server.js on 127.0.0.1:3000
│   ├─ utils->check_server_status()       → GET /auth/api/server-status, exact token match
│   ├─ notification thread (tray balloon when detect.completed)
│   └─ webview_ui::Render()
│
├─ detect/UI/webview_ui.cpp   ← the entire UI layer
│   ├─ host window: WS_POPUP + WS_EX_LAYERED, 614×315, rounded region, alpha fade-in
│   ├─ webview::webview (WebView2, no devtools)
│   ├─ w.set_html(HTML_PAGE)  ← page is compiled into the binary, not fetched
│   ├─ JS↔C++ bridge: agreeTos, declineTos, submitPin, revealWindow, exitApp,
│   │                 setWindowRadius, startDrag
│   └─ curl calls to 127.0.0.1:3000 (theme payload, everything else via c_utils/c_scanapi)
│
└─ panel/server.js  (Node 20+/Express 5, port 3000)
    ├─ /panel/*            operator console (panel/public/index.html)
    └─ /auth/api/*         the scanner-facing API the exe talks to
```

There is **no** ImGui, **no** D3D overlay, and **no** remote page load. The `detect`
window is Chromium rendering a 52 KB HTML string that lives inside the `.exe`.

---

## 2. The embedded page (the "frontend")

`detect/UI/webview_ui.cpp` holds the page as an XOR-obfuscated byte array:

| Item | Location |
| --- | --- |
| `HTML_XOR_KEY[8]` | `webview_ui.cpp:424` |
| `HTML_ENC_LEN` | `webview_ui.cpp:425` (currently 52648 bytes) |
| `HTML_ENC[]` | `webview_ui.cpp:426` … `~3718` |
| `GetHtmlPage()` — decrypts on first use into a static `std::string` | `webview_ui.cpp:3719` |
| `#define HTML_PAGE GetHtmlPage()` | `webview_ui.cpp:3729` |
| `w.set_html(HTML_PAGE)` | `webview_ui.cpp:4316` |

The page is one file: markup, CSS and JS inline. Stages are `tos → pin → scanning →
done → error → selfscan`, all switched client-side by `show(stage)`; the native side
only tells the page which stage applies through `compute_stage()`
(`webview_ui.cpp:290`) and a state-forwarder that polls it.

### Editing it

`tools/patch_ui_html.js` decodes, edits and re-encodes the blob:

```powershell
node tools\patch_ui_html.js --extract     # write detect/UI/unpacked/index.html (readable)
# edit REPLACEMENTS in the script, or hand-edit detect/UI/unpacked/index.html
node tools\patch_ui_html.js               # apply REPLACEMENTS + re-encode
node tools\patch_ui_html.js --from-file   # re-encode the hand-edited unpacked file
```

The tool rewrites `HTML_ENC[]` and the `HTML_ENC_LEN` constant. Round-trip is
byte-exact (`--from-file` on an unmodified page reproduces the same hash), so it is
safe to run repeatedly. `detect/UI/unpacked/index.html` is a generated reference
copy — the build reads the C++ array, not that file.

---

## 3. Every network endpoint, and where it is called from

| Purpose | Exe caller | Endpoint | Panel handler (`panel/server.js`) |
| --- | --- | --- | --- |
| Liveness gate | `utils/detection/utils.cpp:680` | `GET /auth/api/server-status` | `:108` — returns the exact magic token |
| PIN validation | `webview_ui.cpp:271` → `c_utils::check_session_exists` | `GET /auth/api/exists/:pin` | `:114` — auto-creates a session for any 8-digit PIN |
| Theme / branding | `webview_ui.cpp:100` `fetch_theme_raw()` | `GET /auth/api/style/:pin/:game` | `:140` — returns the token set (`accent`, `bg`, `fg`, `title`, …) |
| Localised strings | `utils` | `GET /auth/user/strings/getstrings/:pin` | `:157` |
| VPN / self-scan probes | `detections` | `GET /auth/security/detection/vpn`, `/self` | `:131`, `:135` |
| Scan start | `scan_api/scanapi.cpp:37` | `POST /auth/api/scanning/start-scan/:pin` | `:162` |
| Stage updates | `scan_api/scanapi.cpp:65` | `POST /auth/api/scanning/update-stage` | `:184` |
| Ping | `detections/detection_root.cpp:100` | `POST /auth/api/scanning/ping/:pin` | `:219` |
| Log upload | `detections/detection_root.cpp` | `POST /auth/api/sessions/upload/:pin` | `:226` |
| Completion | `scan_api/scanapi.cpp:80` | `POST /auth/api/scanning/complete` | `:204` |
| Telemetry v2 (signed) | `scan_api/telemetry_v2_keys.hpp:41/46/51` | `POST /auth/api/scanning/v2/{handshake,record,finalize}` | **not implemented** → handshake fails → `v2_active = false` → legacy endpoints above are used |

The base URL for the scanner API is set at `detections/detection_root.cpp:158`
(`c_scanapi("http://127.0.0.1:3000/auth", pin)`).

Telemetry v2 is an ECDSA-P256-signed channel against a pinned server public key
(`RuleDelivery::LoadServerP256PubKey`). A local panel cannot satisfy it without that
private key, so `scanapi.cpp:37-38` treats a failed handshake as "v2 off" and falls
back to the plain JSON endpoints — which the panel does implement. Nothing breaks;
the signed path simply never activates offline.

---

## 4. What `detect.ac` was, and what changed

The hostname only ever appeared as **branding and legal copy inside the embedded
page**, plus one window-title fallback in C++. It was never a navigation target.

Changed:

| Where | Before | After |
| --- | --- | --- |
| Page `<title>` | `detect.ac` | `Detect \| Local Panel` |
| Top-bar brand | `detect.ac` | `detect.local` |
| ToS / privacy links | `https://detect.ac/tos`, `/privacy` | `http://127.0.0.1:3000/tos`, `/privacy` |
| Discord link | `https://detect.ac/discord` | `http://127.0.0.1:3000/panel` |
| "Done" subtitle | "submitted to detect.ac" | "submitted to the local panel" |
| Error stage title | "Could not reach detect.ac" | "Could not reach the local panel" |
| Error stage body | VPN / firewall advice | "Start panel/server.js on 127.0.0.1:3000 and try again." |
| Theme fallback title (`webview_ui.cpp:151`) | `detect.ac` | `detect.local` |

Deliberately left alone: the EULA/trademark/company paragraphs and the
`mailto:detect.ac@detect.ac` contact addresses — that is legal text, not routing.

Remaining external URLs in the binary are unrelated to the product backend:
the WebView2 runtime bootstrapper/download page (Microsoft) used only when the
Evergreen runtime is missing, and Google Fonts inside the *advanced theme* template
(`buildAdvancedSrcdoc`) which the local panel never triggers.

---

## 5. Panel auto-start

`webview_ui::ensure_local_panel()` (`webview_ui.cpp:3739`, called from
`main.cpp:140`) runs before the window is created:

1. `GET /auth/api/server-status` with a 2 s timeout. Body must start with
   `9rmIoOxb4BkQ33wm3PGp2` — the same token `check_server_status()` compares against.
2. If that fails, look for `panel\server.js`, in this order:
   `<exe dir>`, `<exe dir>\..`, `<exe dir>\..\..`, `<exe dir>\..\..\..`, `<cwd>`.
3. Locate `node.exe`: `SearchPathW`, then `%ProgramFiles%\nodejs\node.exe`, then
   `%LOCALAPPDATA%\Programs\nodejs\node.exe`.
4. `CreateProcessW(node "…\panel\server.js")` with `CREATE_NO_WINDOW`, working
   directory set to the panel folder.
5. Re-probe every 300 ms for up to 7.5 s.

So `build\detect\detect-fivem.exe` finds `panel/` two levels up and brings it up
itself. If the panel is already listening, it is left untouched and nothing is
spawned. The child panel keeps running after the scanner exits, which is what the
operator console at `http://127.0.0.1:3000/panel` needs.

---

## 6. Build & run

```powershell
& 'C:\Program Files\xmake\xmake.exe' config -m release -p windows -a x64 `
    --game=fivem --builddir=build\intermediate\fivem
& 'C:\Program Files\xmake\xmake.exe' -y

Copy-Item build\intermediate\fivem\windows\x64\release\detect-fivem.exe `
          build\detect\detect-fivem.exe -Force
```

`--game=<variant>` is mandatory (`i_total_stages` is only declared per game in
`vars.h`). Valid values: `minecraft, siege, gmod, fivem, freefire, roblox, fortnite,
cod, rust, dayz, cs`.

Runtime requirements: Administrator, Edge WebView2 Evergreen Runtime, Node.js on the
machine or panel dependencies vendored at `panel\node_modules`.

The PIN is parsed from the executable name suffix `-<8 digits>.exe`; the default
`00000000` means "ask the user".

---

## 7. Verified

- `node panel\server.js` + curl on `server-status`, `exists/:pin`, `style/:pin/:game`,
  `start-scan`, `update-stage`, `ping`, `complete`, `sessions` → all 200 with the
  shapes the exe parses.
- Cold start with port 3000 closed: launching `detect-fivem.exe` spawned
  `node …\panel\server.js` (pid verified), port 3000 came up, WebView2 processes
  attached, and the rendered page showed the panel-supplied theme
  (cyan `#00e5ff` accent, title "Detect Scanner").
- Blob round-trip is hash-stable; build links clean (`build ok`).
