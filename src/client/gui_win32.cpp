#include "client/client.h"
#include "common/endpoint.h"
#include "common/log.h"
#include "common/util.h"

#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>

#include <cstdlib>
#include <deque>
#include <iterator>
#include <mutex>
#include <string>
#include <vector>

using namespace hvpn;

#ifndef GWLP_USERDATA
#define GWLP_USERDATA (-21)
#endif

static constexpr int IDC_NETWORK = 1003;
static constexpr int IDC_LOGIN = 1004;
static constexpr int IDC_PASSWORD = 1005;
static constexpr int IDC_CONNECT = 1006;
static constexpr int IDC_LIST = 1007;
static constexpr int IDC_UP = 1008;
static constexpr int IDC_DOWN = 1009;
static constexpr int IDC_APPLY = 1010;
static constexpr int IDC_LOG = 1011;
static constexpr int IDC_STATUS = 1012;
static constexpr int IDC_IP = 1013;
static constexpr int IDC_PING = 1014;
static constexpr int IDC_TRAFFIC = 1015;
static constexpr int IDC_PEERS = 1016;
static constexpr int IDC_HINT = 1017;
static constexpr int IDC_TITLE = 1018;

static constexpr UINT_PTR kTimer = 1;

static std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

static std::string narrow(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

static std::wstring get_text(HWND h) {
    int n = GetWindowTextLengthW(h);
    std::wstring s(static_cast<size_t>(n + 1), L'\0');
    GetWindowTextW(h, s.data(), n + 1);
    s.resize(static_cast<size_t>(n));
    return s;
}

static bool is_admin() {
    BOOL admin = FALSE;
    PSID group = nullptr;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0, &group)) {
        CheckTokenMembership(nullptr, group, &admin);
        FreeSid(group);
    }
    return admin != FALSE;
}

static std::wstring appdata_dir() {
    wchar_t buf[MAX_PATH * 4] = {};
    DWORD n = GetEnvironmentVariableW(L"APPDATA", buf, static_cast<DWORD>(std::size(buf)));
    std::wstring base = n ? std::wstring(buf, n) : L".";
    std::wstring dir = base + L"\\hvpn";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

static std::wstring ini_path() {
    return appdata_dir() + L"\\client.ini";
}

static void append_log(HWND edit, const std::wstring& line) {
    int len = GetWindowTextLengthW(edit);
    if (len > 200000) {
        SetWindowTextW(edit, L"");
        len = 0;
    }
    SendMessageW(edit, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
    std::wstring text = line + L"\r\n";
    SendMessageW(edit, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(text.c_str()));
    SendMessageW(edit, EM_SCROLLCARET, 0, 0);
}

struct App {
    HWND endpoint = nullptr;
    HWND network = nullptr;
    HWND login = nullptr;
    HWND password = nullptr;
    HWND connect = nullptr;
    HWND list = nullptr;
    HWND up = nullptr;
    HWND down = nullptr;
    HWND apply = nullptr;
    HWND log = nullptr;
    HWND status = nullptr;
    HWND ip = nullptr;
    HWND ping = nullptr;
    HWND traffic = nullptr;
    HWND peers = nullptr;
    HWND hint = nullptr;
    HWND title = nullptr;
    HWND lbl_network = nullptr;
    HWND lbl_login = nullptr;
    HWND lbl_password = nullptr;
    HWND lbl_up = nullptr;
    HWND lbl_down = nullptr;
    HFONT font = nullptr;
    HFONT big = nullptr;
    HFONT small = nullptr;
    HBRUSH bg = nullptr;
    HBRUSH panel = nullptr;
    ClientEngine engine;
    bool no_tun = false;
    std::mutex log_mu;
    std::deque<std::wstring> log_queue;
    std::vector<bool> untrusted;
    uint64_t last_ms = 0;
    uint64_t last_rx = 0;
    uint64_t last_tx = 0;
};

static void save_settings(App* app) {
    std::wstring ini = ini_path();
    std::wstring login = get_text(app->login);
    std::wstring up = get_text(app->up);
    std::wstring down = get_text(app->down);
    WritePrivateProfileStringW(L"client", L"login", login.c_str(), ini.c_str());
    WritePrivateProfileStringW(L"client", L"up", up.c_str(), ini.c_str());
    WritePrivateProfileStringW(L"client", L"down", down.c_str(), ini.c_str());
}

static void load_settings(App* app) {
    std::wstring ini = ini_path();
    wchar_t buf[512];
    GetPrivateProfileStringW(L"client", L"login", L"player", buf, 512, ini.c_str());
    SetWindowTextW(app->login, buf);
    GetPrivateProfileStringW(L"client", L"up", L"10000", buf, 512, ini.c_str());
    SetWindowTextW(app->up, buf);
    GetPrivateProfileStringW(L"client", L"down", L"10000", buf, 512, ini.c_str());
    SetWindowTextW(app->down, buf);
}

static HWND make_edit(HWND parent, HMENU id, DWORD style, HFONT font) {
    HWND h = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | style,
                             0, 0, 100, 26, parent, id, nullptr, nullptr);
    SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    return h;
}

static HWND make_label(HWND parent, const wchar_t* text, HFONT font) {
    HWND h = CreateWindowExW(0, L"STATIC", text, WS_CHILD | WS_VISIBLE, 0, 0, 100, 20,
                             parent, nullptr, nullptr, nullptr);
    SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    return h;
}

static void toggle_connection(App* app) {
    auto s = app->engine.snapshot();
    if (s.running) {
        SetWindowTextW(app->connect, L"Подключиться");
        EnableWindow(app->connect, FALSE);
        app->engine.stop();
        EnableWindow(app->connect, TRUE);
        return;
    }
    if (!app->no_tun && !is_admin()) {
        MessageBoxW(nullptr, L"Запустите приложение от имени администратора.", L"HyperVPN", MB_ICONWARNING);
        return;
    }
    ClientConfig cfg;
    cfg.server = kServerHost;
    cfg.port = kServerPort;
    cfg.network = kDefaultNetwork;
    cfg.login = narrow(get_text(app->login));
    cfg.password = narrow(get_text(app->password));
    cfg.up_kbps = static_cast<uint32_t>(std::atoi(narrow(get_text(app->up)).c_str()));
    cfg.down_kbps = static_cast<uint32_t>(std::atoi(narrow(get_text(app->down)).c_str()));
    cfg.no_tun = app->no_tun;
    cfg.drop_privileges = false;
    std::wstring dir = appdata_dir();
    cfg.identity_path = narrow(dir + L"\\identity.key");
    cfg.known_peers_path = narrow(dir + L"\\known_peers");
    if (cfg.login.empty() || cfg.password.empty()) {
        MessageBoxW(nullptr, L"Заполните логин и пароль.", L"HyperVPN", MB_ICONWARNING);
        return;
    }
    save_settings(app);
    if (!app->engine.start(cfg)) {
        MessageBoxW(nullptr, L"Не удалось запустить клиент.", L"HyperVPN", MB_ICONERROR);
        return;
    }
    SetWindowTextW(app->connect, L"Отключиться");
    append_log(app->log, L"подключение...");
}

static void set_label(HWND h, const std::wstring& text) {
    SetWindowTextW(h, text.c_str());
}

static void update_ui(App* app) {
    {
        std::lock_guard<std::mutex> g(app->log_mu);
        while (!app->log_queue.empty()) {
            append_log(app->log, app->log_queue.front());
            app->log_queue.pop_front();
        }
    }
    auto s = app->engine.snapshot();
    set_label(app->status, L"STATUS: " + widen(s.connected ? "online" : (s.error.empty() ? s.status : s.error)));
    set_label(app->ip, L"IP: " + (s.ip ? widen(u32_to_ip(s.ip)) : L"-"));
    set_label(app->ping, L"PING: " + (s.rtt_ms >= 0 ? std::to_wstring(s.rtt_ms) + L" ms" : L"-"));
    uint64_t now = now_ms();
    if (app->last_ms && now > app->last_ms) {
        double dt = static_cast<double>(now - app->last_ms) / 1000.0;
        double rx = static_cast<double>(s.rx - app->last_rx) / dt;
        double tx = static_cast<double>(s.tx - app->last_tx) / dt;
        set_label(app->traffic, L"RX " + widen(format_rate(rx)) + L" / TX " + widen(format_rate(tx)));
    }
    app->last_ms = now;
    app->last_rx = s.rx;
    app->last_tx = s.tx;
    set_label(app->peers, L"PEERS: " + std::to_wstring(s.peers.size()));
    SetWindowTextW(app->connect, s.running ? L"Отключиться" : L"Подключиться");

    ListView_DeleteAllItems(app->list);
    app->untrusted.clear();
    int row = 0;
    for (const auto& p : s.peers) {
        std::wstring login = widen(p.login);
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        item.iItem = row;
        item.iSubItem = 0;
        item.pszText = login.data();
        int idx = ListView_InsertItem(app->list, &item);
        std::wstring ip = widen(u32_to_ip(p.ip));
        std::wstring ping = p.rtt_ms >= 0 ? std::to_wstring(p.rtt_ms) + L" ms" : L"-";
        std::wstring rx = widen(format_bytes(p.rx));
        std::wstring tx = widen(format_bytes(p.tx));
        std::wstring key = widen(p.fingerprint) + (p.trusted ? L"" : L"  !!");
        ListView_SetItemText(app->list, idx, 1, ip.data());
        ListView_SetItemText(app->list, idx, 2, ping.data());
        ListView_SetItemText(app->list, idx, 3, rx.data());
        ListView_SetItemText(app->list, idx, 4, tx.data());
        ListView_SetItemText(app->list, idx, 5, key.data());
        app->untrusted.push_back(!p.trusted);
        ++row;
    }
}

static void layout(App* app, HWND hwnd) {
    RECT rc{};
    GetClientRect(hwnd, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    int pad = 16;
    MoveWindow(app->title, pad, 10, 260, 30, TRUE);
    int top = 46;
    MoveWindow(GetDlgItem(hwnd, 2000), pad, top, w - pad * 2, 118, TRUE);
    MoveWindow(app->lbl_network, pad + 320, top + 30, 44, 20, TRUE);
    MoveWindow(app->lbl_login, pad + 500, top + 30, 52, 20, TRUE);
    MoveWindow(app->lbl_password, pad + 10, top + 66, 64, 20, TRUE);
    MoveWindow(app->lbl_up, pad + 320, top + 66, 42, 20, TRUE);
    MoveWindow(app->lbl_down, pad + 452, top + 66, 42, 20, TRUE);
    MoveWindow(app->endpoint, pad + 70, top + 27, 230, 22, TRUE);
    MoveWindow(app->network, pad + 366, top + 26, 116, 26, TRUE);
    MoveWindow(app->login, pad + 556, top + 26, 130, 26, TRUE);
    MoveWindow(app->password, pad + 78, top + 62, 210, 26, TRUE);
    MoveWindow(app->up, pad + 366, top + 62, 78, 26, TRUE);
    MoveWindow(app->down, pad + 498, top + 62, 78, 26, TRUE);
    MoveWindow(app->connect, w - pad - 170, top + 58, 160, 34, TRUE);
    MoveWindow(app->hint, pad + 596, top + 66, 190, 24, TRUE);

    int stats = 178;
    MoveWindow(app->ip, pad + 10, stats, 190, 24, TRUE);
    MoveWindow(app->ping, pad + 220, stats, 150, 24, TRUE);
    MoveWindow(app->traffic, pad + 390, stats, 340, 24, TRUE);
    MoveWindow(app->peers, pad + 740, stats, 120, 24, TRUE);

    int list_top = 208;
    int log_h = 150;
    int list_h = h - list_top - log_h - 42;
    if (list_h < 120) list_h = 120;
    MoveWindow(app->list, pad, list_top, w - pad * 2, list_h, TRUE);
    MoveWindow(app->apply, w - pad - 120, list_top + list_h + 8, 120, 28, TRUE);
    MoveWindow(app->log, pad, list_top + list_h + 44, w - pad * 2, h - (list_top + list_h + 44) - pad, TRUE);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    App* app = reinterpret_cast<App*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            app = reinterpret_cast<App*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));
            app->bg = CreateSolidBrush(RGB(11, 15, 20));
            app->panel = CreateSolidBrush(RGB(14, 21, 32));
            app->font = CreateFontW(-15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                    OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                    DEFAULT_PITCH, L"Segoe UI");
            app->big = CreateFontW(-22, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                   OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                   DEFAULT_PITCH, L"Segoe UI");
            app->small = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                     DEFAULT_PITCH, L"Segoe UI");
            app->title = make_label(hwnd, L"HYPERVPN", app->big);
            CreateWindowExW(0, L"BUTTON", L"Подключение", WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                            0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(2000), nullptr, nullptr);
            std::wstring endpoint_text = widen(std::string(kServerHost) + ":" + std::to_string(kServerPort));
            app->endpoint = make_label(hwnd, endpoint_text.c_str(), app->font);
            app->lbl_network = make_label(hwnd, L"Сеть", app->small);
            app->network = make_edit(hwnd, reinterpret_cast<HMENU>(IDC_NETWORK), ES_READONLY, app->font);
            SetWindowTextW(app->network, widen(kDefaultNetwork).c_str());
            app->lbl_login = make_label(hwnd, L"Логин", app->small);
            app->login = make_edit(hwnd, reinterpret_cast<HMENU>(IDC_LOGIN), 0, app->font);
            app->lbl_password = make_label(hwnd, L"Пароль", app->small);
            app->password = make_edit(hwnd, reinterpret_cast<HMENU>(IDC_PASSWORD), ES_PASSWORD, app->font);
            app->lbl_up = make_label(hwnd, L"Отдача", app->small);
            app->up = make_edit(hwnd, reinterpret_cast<HMENU>(IDC_UP), ES_NUMBER, app->font);
            app->lbl_down = make_label(hwnd, L"Приём", app->small);
            app->down = make_edit(hwnd, reinterpret_cast<HMENU>(IDC_DOWN), ES_NUMBER, app->font);
            app->connect = CreateWindowExW(0, L"BUTTON", L"Подключиться", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                           0, 0, 100, 30, hwnd, reinterpret_cast<HMENU>(IDC_CONNECT), nullptr, nullptr);
            SendMessageW(app->connect, WM_SETFONT, reinterpret_cast<WPARAM>(app->font), TRUE);
            app->hint = make_label(hwnd, L"kbps, 0 = без лимита", app->small);

            app->status = make_label(hwnd, L"idle", app->small);
            app->ip = make_label(hwnd, L"-", app->font);
            app->ping = make_label(hwnd, L"-", app->font);
            app->traffic = make_label(hwnd, L"-", app->font);
            app->peers = make_label(hwnd, L"0", app->font);

            app->list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                        WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                                        0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(IDC_LIST), nullptr, nullptr);
            ListView_SetExtendedListViewStyle(app->list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_GRIDLINES);
            SendMessageW(app->list, WM_SETFONT, reinterpret_cast<WPARAM>(app->font), TRUE);
            const wchar_t* cols[] = {L"Логин", L"Виртуальный IP", L"Пинг", L"RX", L"TX", L"Ключ"};
            int widths[] = {160, 150, 90, 110, 110, 260};
            for (int i = 0; i < 6; ++i) {
                LVCOLUMNW col{};
                col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
                col.pszText = const_cast<wchar_t*>(cols[i]);
                col.cx = widths[i];
                col.iSubItem = i;
                ListView_InsertColumn(app->list, i, &col);
            }

            app->apply = CreateWindowExW(0, L"BUTTON", L"Применить лимит", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                         0, 0, 120, 28, hwnd, reinterpret_cast<HMENU>(IDC_APPLY), nullptr, nullptr);
            SendMessageW(app->apply, WM_SETFONT, reinterpret_cast<WPARAM>(app->font), TRUE);

            app->log = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                       WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL |
                                           ES_READONLY | WS_VSCROLL,
                                       0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(IDC_LOG), nullptr, nullptr);
            SendMessageW(app->log, WM_SETFONT, reinterpret_cast<WPARAM>(app->small), TRUE);

            load_settings(app);
            layout(app, hwnd);
            SetTimer(hwnd, kTimer, 500, nullptr);
            Logger::instance().set_sink([app](LogLevel, const std::string& m) {
                std::lock_guard<std::mutex> g(app->log_mu);
                app->log_queue.push_back(widen(m));
            });
            return 0;
        }
        case WM_SIZE:
            if (app) layout(app, hwnd);
            return 0;
        case WM_TIMER:
            if (app && wp == kTimer) update_ui(app);
            return 0;
        case WM_COMMAND:
            if (!app) break;
            if (LOWORD(wp) == IDC_CONNECT && HIWORD(wp) == BN_CLICKED) {
                toggle_connection(app);
                return 0;
            }
            if (LOWORD(wp) == IDC_APPLY && HIWORD(wp) == BN_CLICKED) {
                uint32_t up = static_cast<uint32_t>(std::atoi(narrow(get_text(app->up)).c_str()));
                uint32_t down = static_cast<uint32_t>(std::atoi(narrow(get_text(app->down)).c_str()));
                app->engine.set_limits(up, down);
                save_settings(app);
                append_log(app->log, L"лимит обновлён");
                return 0;
            }
            break;
        case WM_CTLCOLORSTATIC: {
            HDC dc = reinterpret_cast<HDC>(wp);
            SetTextColor(dc, RGB(220, 230, 242));
            SetBkColor(dc, RGB(11, 15, 20));
            return reinterpret_cast<LRESULT>(app && app->bg ? app->bg : reinterpret_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));
        }
        case WM_CTLCOLORBTN: {
            HDC dc = reinterpret_cast<HDC>(wp);
            SetTextColor(dc, RGB(220, 230, 242));
            SetBkColor(dc, RGB(11, 15, 20));
            return reinterpret_cast<LRESULT>(app && app->bg ? app->bg : reinterpret_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));
        }
        case WM_ERASEBKGND: {
            HDC dc = reinterpret_cast<HDC>(wp);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            FillRect(dc, &rc, app ? app->bg : reinterpret_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));
            return 1;
        }
        case WM_NOTIFY: {
            auto* hdr = reinterpret_cast<NMHDR*>(lp);
            if (app && hdr->idFrom == IDC_LIST && hdr->code == NM_CUSTOMDRAW) {
                auto* cd = reinterpret_cast<NMLVCUSTOMDRAW*>(lp);
                if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
                if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                    size_t idx = static_cast<size_t>(cd->nmcd.dwItemSpec);
                    if (idx < app->untrusted.size() && app->untrusted[idx]) {
                        cd->clrText = RGB(255, 120, 130);
                    }
                    return CDRF_DODEFAULT;
                }
            }
            break;
        }
        case WM_CLOSE:
            if (app) {
                app->engine.stop();
                Logger::instance().set_sink(nullptr);
            }
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE, LPSTR, int show) {
    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);
    crypto_init();

    App app;
    std::wstring cmd = GetCommandLineW();
    app.no_tun = cmd.find(L"--no-tun") != std::wstring::npos;
    if (!app.no_tun && !is_admin()) {
        wchar_t exe[MAX_PATH * 4] = {};
        GetModuleFileNameW(nullptr, exe, static_cast<DWORD>(std::size(exe)));
        HINSTANCE r = ShellExecuteW(nullptr, L"runas", exe, nullptr, nullptr, SW_SHOWNORMAL);
        if (reinterpret_cast<INT_PTR>(r) > 32) return 0;
    }

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(GetStockObject(BLACK_BRUSH));
    wc.lpszClassName = L"HVPNClientWindow";
    wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(0, L"HVPNClientWindow", L"HyperVPN", WS_OVERLAPPEDWINDOW,
                                80, 60, 980, 720, nullptr, nullptr, inst, &app);
    if (!hwnd) return 1;
    ShowWindow(hwnd, show);
    UpdateWindow(hwnd);
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
