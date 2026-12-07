#include "xfrm_manager.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <iostream>
#include <linux/xfrm.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

static int makeUdpSocket(const std::string &ip, uint16_t port) {
    int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;

    int one = 1;
    ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    timeval tv{2, 0};
    ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, ip.c_str(), &addr.sin_addr);

    if (::bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(s);
        return -1;
    }
    return s;
}

int main(int argc, char **argv) {
    bool hold = (argc > 1 && std::string(argv[1]) == "--hold");

    XfrmManager xfrm;
    std::string err;
    if (!xfrm.open(err)) {
        std::cerr << "[FAIL] open: " << err << std::endl;
        return 1;
    }

    ImsIpsecParams p;
    p.local_ip = "127.0.0.1";
    p.remote_ip = "127.0.0.2";
    p.ue_port_c = 50600;
    p.ue_port_s = 50601;
    p.pcscf_port_c = 50610;
    p.pcscf_port_s = 50611;
    p.ue_spi_c = 0x1001;
    p.ue_spi_s = 0x1002;
    p.pcscf_spi_c = 0x2001;
    p.pcscf_spi_s = 0x2002;
    p.ip_proto = IPPROTO_UDP;

    // 20-byte IK for hmac(sha1) 96-bit + 16-byte CK for cbc(aes)
    p.auth_alg = "hmac(sha1)";
    p.auth_trunc_bits = 96;
    p.ik = {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,
            0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x00,0x00,0x00,0x00};

    p.crypt_alg = "cbc(aes)";
    p.ck = {0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,
            0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20};

    std::cout << "[1/4] Installing 4 IMS SAs + 4 SPs via NETLINK_XFRM..." << std::endl;
    if (!xfrm.installImsSession(p, err)) {
        std::cerr << "[FAIL] installImsSession: " << err << std::endl;
        return 1;
    }
    std::cout << "[OK]   4 IMS SAs + 4 SPs installed." << std::endl;

    // Add loopback peer-side policies so 127.0.0.2 decapsulates/encapsulates locally
    if (!xfrm.addSp(p.local_ip, p.ue_port_c, p.remote_ip, p.pcscf_port_s,
                    p.ip_proto, p.pcscf_spi_s, p.reqid_base + 0, XFRM_POLICY_IN, err) ||
        !xfrm.addSp(p.remote_ip, p.pcscf_port_s, p.local_ip, p.ue_port_c,
                    p.ip_proto, p.ue_spi_c, p.reqid_base + 1, XFRM_POLICY_OUT, err)) {
        std::cerr << "[FAIL] peer loopback policies: " << err << std::endl;
        xfrm.removeImsSession(p);
        return 1;
    }

    std::cout << "[2/4] Sending UDP traffic over kernel ESP (AES-CBC + HMAC-SHA1-96)..." << std::endl;
    int s_ue = makeUdpSocket(p.local_ip, p.ue_port_c);
    int s_pcscf = makeUdpSocket(p.remote_ip, p.pcscf_port_s);
    if (s_ue < 0 || s_pcscf < 0) {
        std::cerr << "[FAIL] Failed to bind loopback UDP sockets." << std::endl;
        return 1;
    }

    sockaddr_in dst_pcscf{}, dst_ue{};
    dst_pcscf.sin_family = AF_INET;
    dst_pcscf.sin_port = htons(p.pcscf_port_s);
    inet_pton(AF_INET, p.remote_ip.c_str(), &dst_pcscf.sin_addr);

    dst_ue.sin_family = AF_INET;
    dst_ue.sin_port = htons(p.ue_port_c);
    inet_pton(AF_INET, p.local_ip.c_str(), &dst_ue.sin_addr);

    const char *ping = "REGISTER sip:ims.test SIP/2.0 (ESP-PROTECTED)";
    const char *pong = "SIP/2.0 200 OK (ESP-PROTECTED)";
    char rx[256]{};

    ::sendto(s_ue, ping, std::strlen(ping), 0,
             reinterpret_cast<sockaddr*>(&dst_pcscf), sizeof(dst_pcscf));
    ssize_t n1 = ::recv(s_pcscf, rx, sizeof(rx) - 1, 0);
    bool ok1 = (n1 > 0 && std::string(rx, n1) == ping);
    std::cout << (ok1 ? "[OK]   " : "[FAIL] ") << "UE -> P-CSCF ESP packet: "
              << (n1 > 0 ? std::string(rx, n1) : "TIMEOUT/DROPPED") << std::endl;

    std::memset(rx, 0, sizeof(rx));
    ::sendto(s_pcscf, pong, std::strlen(pong), 0,
             reinterpret_cast<sockaddr*>(&dst_ue), sizeof(dst_ue));
    ssize_t n2 = ::recv(s_ue, rx, sizeof(rx) - 1, 0);
    bool ok2 = (n2 > 0 && std::string(rx, n2) == pong);
    std::cout << (ok2 ? "[OK]   " : "[FAIL] ") << "P-CSCF -> UE ESP packet: "
              << (n2 > 0 ? std::string(rx, n2) : "TIMEOUT/DROPPED") << std::endl;

    ::close(s_ue);
    ::close(s_pcscf);

    if (hold) {
        std::cout << "[3/4] Holding SAs/SPs. Run 'sudo ip -s xfrm state' in another terminal, "
                     "then press Enter to clean up..." << std::endl;
        std::cin.get();
    } else {
        std::cout << "[3/4] Skipping interactive hold (pass --hold to inspect live SAs)." << std::endl;
    }

    std::cout << "[4/4] Cleaning up all SAs and SPs..." << std::endl;
    std::string ignored;
    xfrm.delSp(p.local_ip, p.ue_port_c, p.remote_ip, p.pcscf_port_s, p.ip_proto, XFRM_POLICY_IN, ignored);
    xfrm.delSp(p.remote_ip, p.pcscf_port_s, p.local_ip, p.ue_port_c, p.ip_proto, XFRM_POLICY_OUT, ignored);
    xfrm.removeImsSession(p);

    return (ok1 && ok2) ? 0 : 1;
}
