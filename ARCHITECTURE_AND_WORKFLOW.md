# Detect Scanner (detect.ac) — Architektura, Działanie i Analiza Projektu

## 1. Przegląd i Cel Projektu
**Detect Scanner** (`detect.ac`) to zaawansowany skaner śledczy (forensic anti-cheat / screenshare verification tool) dla systemu Windows (x64), wykorzystywany do weryfikacji i wykrywania niedozwolonego oprogramowania (cheatów, bypassów, modyfikacji pamięci, sterowników DMA, manipulacji rejestrem i artefaktami systemowymi) w grach komputerowych takich jak:
- Minecraft
- Tom Clancy's Rainbow Six Siege
- Garry's Mod
- FiveM (GTA V)
- Free Fire
- Roblox
- Fortnite
- Call of Duty
- Rust
- DayZ
- Counter-Strike

Aplikacja jest uruchamiana na stacji gracza z uprawnieniami administratora i skanuje dziesiątki artefaktów systemu Windows, procesów, pamięci RAM, logów zdarzeń, systemu plików NTFS/FAT32, rejestru, prefetcha oraz nośników USB, a następnie raportuje i przesyła wyniki do serwera centralnego `detect.ac`.

---

## 2. Architektura i Użyte Technologie

### 2.1. Języki i Standardy
- **C++20** (główny kod aplikacji, MSVC `/std:c++20`)
- **C17** (SQLite3)
- **HTML / CSS / JavaScript** (interfejs użytkownika w WebView2)
- **PowerShell** (automatyzacja budowania `build.ps1`)
- **Lua** (`xmake.lua` - deklaratywny system budowania)

### 2.2. Główne Biblioteki i Frameworki (`ext/`)
- **Microsoft Edge WebView2**: Silnik UI bazujący na Chromium, renderujący bezramkowe, zaokrąglone okno z interfejsem webowym.
- **YARA (libyara64)**: Zaawansowany silnik sygnatur binarnych do skanowania plików i pamięci.
- **OpenSSL & CNG (Cryptography Next Generation)**: Szyfrowanie sesji, ECDH, HKDF, AEAD, weryfikacja certyfikatów i SPKI pinning.
- **libcurl**: Komunikacja sieciowa HTTPS z serwerem API `detect.ac`.
- **nlohmann/json**: Parsowanie i serializacja danych JSON (komunikacja API, UI, konfiguracja).
- **SQLite3**: Inspekcja lokalnych baz danych przeglądarek (Chrome, Edge, Brave, Opera, Firefox).
- **fmt**: Formatowanie ciągów znaków i logowania.
- **skCrypt / xorstr**: Obfuskowanie stringów w pamięci i pliku binarnym (`xorstr_`), utrudniające inżynierię wsteczną.

### 2.3. System Budowania
- **xmake**: Zastąpił dawne pliki MSBuild (`detect.sln` / `detect.vcxproj`). Obsługuje prekompilowane nagłówki (`pch.h`), równoległą kompilację (`/MP`), flagi optymalizacyjne (`/O2`, `/fp:fast`, `/Gy`, `/Oi`) oraz kompilację warunkową dla poszczególnych wariantów gier (`--game=<variant>`).
- **build.ps1**: Interaktywne menu konsolowe w PowerShell pozwalające budować pojedyncze warianty lub wszystkie na raz (skrót `Ctrl+B`).

---

## 3. Struktura Folderów i Główne Moduły

```
detect-scanner/
├── xmake.lua                     # Główny skrypt konfiguracyjny xmake
├── build.ps1                     # Interaktywny skrypt budowania PowerShell
├── BUILD.md                      # Dokumentacja techniczna procesu kompilacji
├── ext/                          # Zewnętrzne biblioteki (vendored)
│   ├── include/                  # Nagłówki (WebView2, YARA, OpenSSL, curl, json, itp.)
│   └── lib/                      # Statyczne biblioteki .lib dla MSVC x64
└── detect/                       # Główny kod źródłowy
    ├── main.cpp                  # Punkt wejścia (wWinMain), obsługa okna nadrzędnego i powiadomień
    ├── vars.h                    # Globalna struktura stanu skanera (`vars detect`)
    ├── pch.h                     # Prekompilowany nagłówek (Windows API, STL, biblioteki)
    ├── UI/                       # Interfejs graficzny
    │   ├── webview_ui.h
    │   └── webview_ui.cpp        # Host WebView2, deszyfrowanie HTML, bindowanie JS/C++
    ├── scan_api/                 # Komunikacja z serwerem detect.ac
    │   ├── scanapi.cpp / .hpp    # REST API (start, update stage, complete)
    │   ├── telemetry_v2.cpp/.hpp # Bezpieczny protokół telemetryczny V2 (ECDH, HKDF, AEAD)
    │   └── telemetry_v2_keys.hpp # Klucze publiczne serwera i pinning SPKI
    ├── utils/                    # Narzędzia pomocnicze i ochrona procesu
    │   ├── crypt/                # Algorytmy kryptograficzne, skCrypt, xorstr, cng
    │   ├── logger/               # Bezpieczny logger z łańcuchem weryfikacji integralności (tamper guard)
    │   ├── protection/           # Anti-debug, direct syscalls, integrity heartbeat, hook scanner
    │   ├── thread_pool/          # Pula wątków do równoległego wykonywania reguł skanowania
    │   └── detection/utils.cpp   # Pomocnicze funkcje inspekcji systemu, ścieżek, rejestru
    └── detections/               # Ponad 80 modułów detekcyjnych
        ├── detection_root.cpp    # Orkiestrator skanowania, zarządza pulą zadań i etapami
        ├── client_checks/        # Detekcje specyficzne dla gier (YARA, JVM, Amcache, itp.)
        ├── usnjournal/           # Analiza kroniki NTFS USN Journal pod kątem skasowanych cheatów
        ├── powershell_detections/# Wykrywanie komend PowerShell z logów EVTX
        ├── strings/              # Badanie pamięci procesów (LSASS, Explorer, DNS cache, itp.)
        ├── hardware/             # Detekcja kart DMA, fuserów HDMI, monitorów DDC
        ├── browser_detections/   # Skanowanie historii pobierania i baz SQLite przeglądarek
        └── ...                   # Dziesiątki innych (BAM, Prefetch, EFI, VHD, AHK, itp.)
```

---

## 4. Przepływ Działania Aplikacji (End-to-End)

```mermaid
flowchart TD
    A[Start: wWinMain w main.cpp] --> B[Inicjalizacja Ochrony: protection::Initialize]
    B --> C{Czy uruchomiono jako Administrator?}
    C -- Nie --> D[Wyświetl błąd i Zamknij]
    C -- Tak --> E[Losowanie klas i tytułów okien anti-detect]
    E --> F[Inicjalizacja powiadomień w zasobniku Tray]
    F --> G[webview_ui::Render]
    G --> H{Czy zainstalowany WebView2?}
    H -- Nie --> I[Pobranie i cicha instalacja bootstrapperem MS]
    H -- Tak --> J[Odszyfrowanie HTML_ENC kluczem XOR]
    J --> K[Inicjalizacja WebView2 i Rejestracja Mostu JS-C++]
    K --> L[Wyświetlenie UI - ekran TOS / PIN]
    
    L --> M[Pobranie motywu graficznego z API: style/PIN/game]
    M --> N[Weryfikacja sesji / PIN przez API]
    N --> O[Użytkownik akceptuje TOS i zatwierdza PIN]
    
    O --> P[c_detection::start_scan]
    P --> Q[Start wątku Heartbeat / Telemetria V2]
    P --> R[Utworzenie Puli Wątków - thread_pool]
    R --> S[Równoległe uruchomienie >70 modułów detekcyjnych]
    
    S --> T[Okresowy update etapu i paska postępu do WebView2]
    S --> U[Logowanie wykryć: Logger::instance z log_tamper_guard]
    
    S --> V[Oczekiwanie na zakończenie wszystkich zadań]
    V --> W[scan_api->complete_scan & telemetry_v2->finalize]
    W --> X[Powiadomienie Toast / Tray: Scan Complete]
    X --> Y[Odliczanie 11s lub kliknięcie Exit -> Czyste zamknięcie]
```

### Szczegółowy opis krok po kroku:

1. **Inicjalizacja i Ochrona Procesu (`main.cpp`)**:
   - `protection::Initialize()`: Konfiguracja filtrów SEH, detekcja debuggera, wstrzykiwanych bibliotek, podmian w tablicach syscalli NT.
   - Weryfikacja uprawnień administracyjnych (`IsUserAnAdmin`).
   - Losowanie nazw klas okien (`s_wndClass`, `s_wndTitle`), aby uniemożliwić botom i cheat bypasserom wykrycie okna za pomocą `FindWindow`.
   - Start wątku nasłuchującego na zakończenie skanowania (`listen_for_detection_complete`).

2. **Warstwa Interfejsu Użytkownika (`webview_ui.cpp`)**:
   - Sprawdzenie obecności Microsoft Edge WebView2 Runtime; w razie braku następuje autoryzowane pobranie oficjalnego instalatora Microsoftu z weryfikacją podpisu cyfrowego (`atlas::VerifyFile`).
   - Odszyfrowanie zaszyfrowanego w pamięci binarnej interfejsu HTML/CSS/JS (`HTML_ENC` deszyfrowany kluczem `HTML_XOR_KEY`).
   - Rejestracja dwukierunkowej komunikacji JS <-> C++:
     - `agreeTos`, `declineTos`: Akceptacja / odrzucenie warunków.
     - `submitPin`: Walidacja kodu PIN w sesji serwerowej.
     - `startDrag`, `setWindowRadius`, `revealWindow`, `exitApp`: Kontrola okna bezramkowego.
   - Dynamiczne pobranie spersonalizowanego motywu wizualnego z serwera (`https://detect.ac/auth/api/style/<PIN>/<GAME>`) i wstrzyknięcie przez `window.applyTheme`.
   - Ciągłe przekazywanie stanu (progres, etap, komunikat) z C++ do frontendu za pomocą wywołań `window.detectUI.setState(...)` co 100 ms.

3. **Orkiestracja Skanowania (`detection_root.cpp`)**:
   - Inicjalizacja sesji kryptograficznej `telemetry_v2` (wymiana kluczy ECDH, negocjacja sesji z serwerem).
   - Uruchomienie wątku `heartbeat_thread` wysyłającego cykliczne pingi (co sekundę/kilka sekund) w celu potwierdzenia obecności skanera.
   - Stworzenie puli wątków dopasowanej do liczby rdzeni procesora (`thread_pool pool`).
   - Dodanie dziesiątek zadań detekcyjnych do kolejki wątków. W zależności od flagi kompilacji dla danej gry (`DETECT_MINECRAFT`, `DETECT_FIVEM`, `DETECT_CS`, itd.), dołączane są dedykowane moduły (np. skanowanie JVM, parser kont Minecrafta, moduł pamięci FiveM, sprawdzanie DMA dla gier turniejowych).
   - W trakcie wykonywania zadań moduł aktualizuje postęp (`utils->increment_progress()`) oraz synchronizuje 13 faz skanowania z serwerem i interfejsem graficznym.

4. **Kluczowe Obszary Detekcji**:
   - **USN Journal**: Śledzenie historii usunięć, modyfikacji i manipulacji rozmiarem kroniki NTFS.
   - **Pamięć i Wstrzyknięcia**: Weryfikacja wątków w stanie suspended, OpenSavePidlMRU, PE Injection, hollowingu procesów.
   - **Logi Zdarzeń**: Wykrywanie czyszczenia dzienników Windows (`1102`, `104`), podmian sterowników, exploitów na eventlog.
   - **Rejestr i BAM/DAM**: Background Activity Moderator (uruchamiane pliki, data instalacji, skasowane wpisy).
   - **Prefetch & Shimcache & Amcache**: Weryfikacja integralności sum kontrolnych, wykrywanie modyfikacji rozszerzeń (.exe uruchomione jako .png/.txt), usuwanie prefetcha.
   - **Sprzęt i Bypassery**: Wykrywanie kart DMA (Direct Memory Access), emulatorów sprzętowych, fuserów HDMI, AHK, maszyn wirtualnych VHD, sandboxów.
   - **Sygnatury YARA**: Skanowanie pamięci i dysku pod kątem znanych sygnatur stringów i heksadecymalnych struktur cheatów.

5. **Raportowanie i Finalizacja**:
   - Szyfrowane logi z podpisem HMAC/AEAD trafiają do `Logger::instance()`.
   - Wywołanie `scan_api->complete_scan()` zamyka sesję po stronie serwera.
   - Interfejs przechodzi do stanu `done`, a po 11 sekundach aplikacja bezpiecznie i automatycznie czyści swoje tymczasowe pliki i kończy działanie.

---

## 5. Kluczowe Pliki w Projekcie

| Ścieżka pliku | Rola i odpowiedzialność |
|---------------|--------------------------|
| `detect/main.cpp` | **Entry Point**: `wWinMain`, inicjalizacja ochrony, podstawa okna Win32, obsługa tray icon. |
| `detect/vars.h` | **Centralny stan**: Struktura `vars detect` przechowująca PIN, flagi, postęp, warianty gier. |
| `detect/UI/webview_ui.cpp` | **Frontend & Host UI**: Logika WebView2, deszyfrowanie HTML, most JS-C++, stylizacja. |
| `detect/detections/detection_root.cpp` | **Mózg skanowania**: Konfiguracja puli wątków, kolejkowanie wszystkich detekcji, raportowanie etapów. |
| `detect/scan_api/telemetry_v2.cpp` | **Kryptografia i telemetria**: Komunikacja z serwerem, ECDH, HKDF, bezpieczny transport detekcji. |
| `detect/scan_api/scanapi.cpp` | **REST API**: Wrapper na cURL realizujący start sesji, pingi i finalizację. |
| `detect/utils/logger/log_tamper_guard.hpp` | **Ochrona logów**: Łańcuch kryptograficzny gwarantujący, że żaden cheat nie zmanipulował logów w locie. |
| `detect/utils/protection/integrity_check.cpp` | **Anti-tamper**: Detekcja debuggerów, hooków w NTDLL i modyfikacji pamięci własnej skanera. |
| `xmake.lua` | **Definicja budowania**: Kompilacja wielowariantowa, flagi MSVC, dołączanie bibliotek. |

---

## 6. Lista Potencjalnych Problemów i Miejsc do Poprawy

1. **Zaszyty na stałe HTML w kodzie źródłowym (`HTML_ENC` w `webview_ui.cpp`)**:
   - Tablica `HTML_ENC` zajmuje ponad 52 KB w pliku `.cpp` (tysiące linii heksadecymalnych). Utrudnia to edycję UI, debugowanie frontendu i śledzenie zmian w systemie kontroli wersji Git.
   - *Rekomendacja*: Wydzielenie frontendu do dedykowanego katalogu (np. `detect/UI/assets/`) i dołączenie skryptu / reguły w `xmake.lua` pakującej zasoby automatycznie podczas kompilacji.

2. **Zależność od prekompilowanych nagłówków (`pch.h`)**:
   - W pliku `pch.h` załączony jest olbrzymi blok nagłówków Windows API i bibliotek zewnętrznych. Jeśli jakikolwiek plik `.cpp` nie załączy `pch.h`, kompilator MSVC rzuca błąd `C1010`. W `xmake.lua` część plików musiała otrzymać wyjątek `/Y-`.
   - *Rekomendacja*: Ujednolicenie konfiguracji nagłówków prekompilowanych lub modularizacja.

3. **Wymóg predefiniowanych wariantów gry w kodzie (`#ifdef DETECT_*`)**:
   - Liczba etapów `i_total_stages` oraz dobór wariantów jest sztywno zaszyty w `#ifdef` w czasie kompilacji. Nie można zmienić gry dynamicznie bez ponownej kompilacji pliku binarnego.
   - *Rekomendacja*: Rozważenie możliwości dynamicznego pobierania konfiguracji skanowania z serwera na podstawie PINu sesji.

4. **Obsługa błędów sieciowych w pętli skanowania**:
   - Jeśli serwer `detect.ac` utraci łączność w trakcie wielominutowego skanowania, część funkcji ponawia próby, ale niektóre moduły mogą zawiesić pulę wątków.

5. **Współbieżność dostępu do globalnej struktury `detect`**:
   - W strukturze `vars detect` część pól to `std::atomic`, jednak inne (jak `detect.scanned`, `detect.output_log`) są zwykłymi typami mutowanymi z różnych wątków bez pełnej synchronizacji muteksem, co może prowadzić do data race.

---

## 7. Status Integracji z Obsidian przez Serwer MCP

- Plik konfiguracyjny MCP w środowisku: `C:\Users\alanm\.gemini\config\mcp_config.json`.
- Obecnie plik konfiguracyjny jest pusty (0 bajtów) i w bieżącej sesji narzędziowej nie ma jeszcze zarejestrowanego aktywnego serwera Obsidian MCP.
- Aby zautomatyzować bezpośredni zapis notatek do Twojego skarbca (Vault) Obsidian:
  1. Wskaż dokładną ścieżkę do Twojego Obsidian Vault (np. `C:\Users\alanm\Documents\ObsidianVault` lub folder w OneDrive).
  2. Skonfigurujemy serwer MCP w `mcp_config.json`.
  3. Niniejszy plik został zapisany jako `ARCHITECTURE_AND_WORKFLOW.md` bezpośrednio w repozytorium projektu, skąd może być natychmiast zaimportowany do Obsidian.
