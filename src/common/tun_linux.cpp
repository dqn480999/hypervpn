#include "common/tun.h"
#include "common/log.h"
#include "common/util.h"

#ifdef HVPN_LINUX

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <linux/if_tun.h>
#include <net/if.h>

namespace hvpn {

class LinuxTun final : public ITun {
public:
    ~LinuxTun() override { close(); }

    bool open(const TunConfig& cfg, std::string& err) override {
        close();
        fd_ = ::open("/dev/net/tun", O_RDWR | O_CLOEXEC);
        if (fd_ < 0) {
            err = std::string("open /dev/net/tun: ") + std::strerror(errno);
            return false;
        }
        ifreq ifr{};
        std::strncpy(ifr.ifr_name, cfg.name.c_str(), IFNAMSIZ - 1);
        ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
        if (ioctl(fd_, TUNSETIFF, &ifr) < 0) {
            err = std::string("TUNSETIFF: ") + std::strerror(errno);
            ::close(fd_);
            fd_ = -1;
            return false;
        }
        name_ = ifr.ifr_name;
        if (cfg.ip == 0) {
            err = "invalid virtual ip";
            close();
            return false;
        }
        std::string cidr = u32_to_ip(cfg.ip) + "/" + std::to_string(prefix_from_mask(cfg.mask));
        if (run_program({"/sbin/ip", "addr", "replace", cidr, "dev", name_}) != 0) {
            err = "ip addr failed";
            close();
            return false;
        }
        if (run_program({"/sbin/ip", "link", "set", "dev", name_, "mtu", std::to_string(cfg.mtu), "up"}) != 0) {
            err = "ip link failed";
            close();
            return false;
        }
        if (cfg.install_routes) {
            std::string net = u32_to_ip(cfg.ip & cfg.mask) + "/" + std::to_string(prefix_from_mask(cfg.mask));
            run_program({"/sbin/ip", "route", "replace", net, "dev", name_});
            run_program({"/sbin/ip", "route", "replace", "255.255.255.255", "dev", name_});
            run_program({"/sbin/ip", "route", "replace", "224.0.0.0/4", "dev", name_});
        }
        log_info("tun " + name_ + " up " + u32_to_ip(cfg.ip) + " mtu " + std::to_string(cfg.mtu));
        return true;
    }

    int read(uint8_t* buf, size_t n, int timeout_ms) override {
        if (fd_ < 0) return -1;
        pollfd p{};
        p.fd = fd_;
        p.events = POLLIN;
        int r = poll(&p, 1, timeout_ms);
        if (r < 0) {
            if (errno == EINTR) return 0;
            return -1;
        }
        if (r == 0) return 0;
        if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
        ssize_t got = ::read(fd_, buf, n);
        if (got < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
            return -1;
        }
        return static_cast<int>(got);
    }

    bool write(const uint8_t* buf, size_t n) override {
        if (fd_ < 0) return false;
        ssize_t w = ::write(fd_, buf, n);
        return w == static_cast<ssize_t>(n);
    }

    void close() override {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    bool is_open() const override { return fd_ >= 0; }

private:
    static int prefix_from_mask(uint32_t mask) {
        int n = 0;
        while (mask & 0x80000000u) {
            ++n;
            mask <<= 1;
        }
        return n;
    }

    int fd_ = -1;
    std::string name_;
};

std::unique_ptr<ITun> make_tun() {
    return std::make_unique<LinuxTun>();
}

}

#endif
