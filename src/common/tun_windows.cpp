#include "common/tun.h"
#include "common/log.h"
#include "common/util.h"

#ifdef HVPN_WINDOWS

#include <windows.h>

#include <cstring>
#include <string>
#include <vector>

namespace hvpn {

struct WintunAdapter;
struct WintunSession;

using WintunCreateAdapterFn = WintunAdapter* (*)(const wchar_t*, const wchar_t*, const GUID*);
using WintunCloseAdapterFn = void (*)(WintunAdapter*);
using WintunStartSessionFn = WintunSession* (*)(WintunAdapter*, uint32_t);
using WintunEndSessionFn = void (*)(WintunSession*);
using WintunGetReadWaitEventFn = HANDLE (*)(WintunSession*);
using WintunReceivePacketFn = uint8_t* (*)(WintunSession*, DWORD*);
using WintunReleaseReceivePacketFn = void (*)(WintunSession*, uint8_t*);
using WintunAllocateSendPacketFn = uint8_t* (*)(WintunSession*, DWORD);
using WintunSendPacketFn = void (*)(WintunSession*, uint8_t*);

class WindowsTun final : public ITun {
public:
    ~WindowsTun() override { close(); }

    bool open(const TunConfig& cfg, std::string& err) override {
        close();
        load_library(err);
        if (!create_adapter_) return false;
        adapter_ = create_adapter_(L"hvpn", L"hvpn", nullptr);
        if (!adapter_) {
            err = "WintunCreateAdapter failed";
            return false;
        }
        session_ = start_session_(adapter_, 0x400000);
        if (!session_) {
            err = "WintunStartSession failed";
            close();
            return false;
        }
        event_ = get_event_(session_);
        ip_ = cfg.ip;
        mask_ = cfg.mask;
        std::string ip = u32_to_ip(cfg.ip);
        std::string mask_s = u32_to_ip(cfg.mask);
        run_program({"C:\\Windows\\System32\\netsh.exe", "interface", "ipv4", "set", "address",
                     "name=hvpn", "static", ip, mask_s});
        run_program({"C:\\Windows\\System32\\netsh.exe", "interface", "ipv4", "set", "subinterface",
                     "hvpn", "mtu=" + std::to_string(cfg.mtu), "store=active"});
        if (cfg.install_routes) {
            run_program({"C:\\Windows\\System32\\netsh.exe", "interface", "ipv4", "add", "route",
                         "prefix=10.77.0.0/16", "interface=hvpn", "metric=1", "store=active"});
            run_program({"C:\\Windows\\System32\\netsh.exe", "interface", "ipv4", "add", "route",
                         "prefix=255.255.255.255/32", "interface=hvpn", "metric=1", "store=active"});
        }
        log_info("wintun hvpn up " + ip + " mtu " + std::to_string(cfg.mtu));
        return true;
    }

    int read(uint8_t* buf, size_t n, int timeout_ms) override {
        if (!session_) return -1;
        DWORD wait = WaitForSingleObject(event_, static_cast<DWORD>(timeout_ms));
        if (wait == WAIT_TIMEOUT) return 0;
        if (wait != WAIT_OBJECT_0) return -1;
        DWORD size = 0;
        uint8_t* packet = receive_packet_(session_, &size);
        if (!packet) return 0;
        int result = 0;
        if (size <= n) {
            std::memcpy(buf, packet, size);
            result = static_cast<int>(size);
        }
        release_packet_(session_, packet);
        return result;
    }

    bool write(const uint8_t* buf, size_t n) override {
        if (!session_) return false;
        uint8_t* packet = allocate_send_(session_, static_cast<DWORD>(n));
        if (!packet) return false;
        std::memcpy(packet, buf, n);
        send_packet_(session_, packet);
        return true;
    }

    void close() override {
        if (session_) {
            end_session_(session_);
            session_ = nullptr;
        }
        if (adapter_) {
            close_adapter_(adapter_);
            adapter_ = nullptr;
        }
        if (library_) {
            FreeLibrary(static_cast<HMODULE>(library_));
            library_ = nullptr;
        }
    }

    bool is_open() const override { return session_ != nullptr; }

private:
    void load_library(std::string& err) {
        if (library_) return;
        HMODULE mod = LoadLibraryW(L"wintun.dll");
        if (!mod) {
            err = "wintun.dll not found next to hvpn-client.exe";
            return;
        }
        library_ = mod;
        create_adapter_ = reinterpret_cast<WintunCreateAdapterFn>(GetProcAddress(mod, "WintunCreateAdapter"));
        close_adapter_ = reinterpret_cast<WintunCloseAdapterFn>(GetProcAddress(mod, "WintunCloseAdapter"));
        start_session_ = reinterpret_cast<WintunStartSessionFn>(GetProcAddress(mod, "WintunStartSession"));
        end_session_ = reinterpret_cast<WintunEndSessionFn>(GetProcAddress(mod, "WintunEndSession"));
        get_event_ = reinterpret_cast<WintunGetReadWaitEventFn>(GetProcAddress(mod, "WintunGetReadWaitEvent"));
        receive_packet_ = reinterpret_cast<WintunReceivePacketFn>(GetProcAddress(mod, "WintunReceivePacket"));
        release_packet_ = reinterpret_cast<WintunReleaseReceivePacketFn>(GetProcAddress(mod, "WintunReleaseReceivePacket"));
        allocate_send_ = reinterpret_cast<WintunAllocateSendPacketFn>(GetProcAddress(mod, "WintunAllocateSendPacket"));
        send_packet_ = reinterpret_cast<WintunSendPacketFn>(GetProcAddress(mod, "WintunSendPacket"));
        if (!create_adapter_ || !start_session_ || !receive_packet_ || !allocate_send_) {
            err = "wintun.dll has wrong exports";
        }
    }

    void* library_ = nullptr;
    WintunAdapter* adapter_ = nullptr;
    WintunSession* session_ = nullptr;
    HANDLE event_ = nullptr;
    uint32_t ip_ = 0;
    uint32_t mask_ = 0;

    WintunCreateAdapterFn create_adapter_ = nullptr;
    WintunCloseAdapterFn close_adapter_ = nullptr;
    WintunStartSessionFn start_session_ = nullptr;
    WintunEndSessionFn end_session_ = nullptr;
    WintunGetReadWaitEventFn get_event_ = nullptr;
    WintunReceivePacketFn receive_packet_ = nullptr;
    WintunReleaseReceivePacketFn release_packet_ = nullptr;
    WintunAllocateSendPacketFn allocate_send_ = nullptr;
    WintunSendPacketFn send_packet_ = nullptr;
};

std::unique_ptr<ITun> make_tun() {
    return std::make_unique<WindowsTun>();
}

}

#endif
