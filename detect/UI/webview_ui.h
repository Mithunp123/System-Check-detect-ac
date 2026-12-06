#ifndef DETECT_UI_WEBVIEW_UI_H
#define DETECT_UI_WEBVIEW_UI_H

namespace webview_ui {

void Render();

// Probes http://127.0.0.1:3000 and, when nothing answers, launches
// panel/server.js with the local Node runtime. Returns true when the panel
// is reachable afterwards.
bool ensure_local_panel();

}

#endif
