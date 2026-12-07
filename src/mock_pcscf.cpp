#include <arpa/inet.h>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <poll.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>

static volatile sig_atomic_t g_running = 1;
static void onSig(int) { g_running = 0; }

static int bindUdp(const std::string &ip, uint16_t port) {
    int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    int one = 1;
    ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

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

static std::string getHeader(const std::string &msg, const std::string &name) {
    std::istringstream iss(msg);
    std::string line;
    std::string prefix = name + ":";
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) break;
        if (line.size() >= prefix.size() &&
            strncasecmp(line.c_str(), prefix.c_str(), prefix.size()) == 0) {
            size_t pos = prefix.size();
            while (pos < line.size() && line[pos] == ' ') ++pos;
            return line.substr(pos);
        }
    }
    return "";
}

static std::string extractUserFromHdr(const std::string &hdr) {
    auto pos = hdr.find("sip:");
    if (pos == std::string::npos) return "";
    pos += 4;
    auto at = hdr.find('@', pos);
    if (at == std::string::npos) return "";
    return hdr.substr(pos, at - pos);
}

static std::string ensureToTag(const std::string &to_hdr, const std::string &tag) {
    if (to_hdr.find(";tag=") != std::string::npos) return to_hdr;
    return to_hdr + ";tag=" + tag;
}

static void sendSip(int sock, const sockaddr_in &peer, const std::string &resp) {
    ::sendto(sock, resp.data(), resp.size(), 0,
             reinterpret_cast<const sockaddr*>(&peer), sizeof(peer));
}

struct PendingInvite {
    sockaddr_in peer{};
    std::string via, from, to, call_id, cseq;
    bool has_text_m = false;
};

int main(int argc, char **argv) {
    bool verbose = (argc > 1 && std::string(argv[1]) == "--verbose");

    std::signal(SIGINT, onSig);
    std::signal(SIGTERM, onSig);

    const std::string kIp = "127.0.0.2";
    const uint16_t kUnprotPort = 5060;
    const uint16_t kProtPortC  = 50610;
    const uint16_t kProtPortS  = 50611;

    int s_unprot = bindUdp(kIp, kUnprotPort);
    int s_prot   = bindUdp(kIp, kProtPortS);
    if (s_unprot < 0 || s_prot < 0) {
        std::cerr << "[P-CSCF] Failed to bind sockets on " << kIp << std::endl;
        return 1;
    }

    std::unordered_map<std::string, std::string> user_sec_server;
    std::unordered_map<std::string, PendingInvite> pending_invites;
    uint32_t next_spi = 0x20000;
    uint64_t tag_seq = 1;
    uint64_t reg_ok = 0, inv_rx = 0, prack_rx = 0, bye_rx = 0;

    std::cout << "[P-CSCF] Multi-UE mode on " << kIp << ":" << kUnprotPort
              << " (unprotected) & :" << kProtPortS << " (ESP protected)" << std::endl;

    pollfd fds[2]{};
    fds[0].fd = s_unprot; fds[0].events = POLLIN;
    fds[1].fd = s_prot;   fds[1].events = POLLIN;

    char buf[8192];
    while (g_running) {
        int r = ::poll(fds, 2, 200);
        if (r <= 0) continue;

        for (int i = 0; i < 2; ++i) {
            if (!(fds[i].revents & POLLIN)) continue;
            bool is_protected = (i == 1);

            sockaddr_in peer{};
            socklen_t plen = sizeof(peer);
            ssize_t n = ::recvfrom(fds[i].fd, buf, sizeof(buf) - 1, 0,
                                   reinterpret_cast<sockaddr*>(&peer), &plen);
            if (n <= 4) continue; // Ignore keep-alive CRLFs
            buf[n] = '\0';

            std::string msg(buf, static_cast<size_t>(n));
            auto crlf = msg.find("\r\n");
            if (crlf == std::string::npos) continue;
            std::string first_line = msg.substr(0, crlf);

            std::string via     = getHeader(msg, "Via");
            std::string from    = getHeader(msg, "From");
            std::string to      = getHeader(msg, "To");
            std::string call_id = getHeader(msg, "Call-ID");
            std::string cseq    = getHeader(msg, "CSeq");
            std::string auth    = getHeader(msg, "Authorization");
            std::string sec_ver = getHeader(msg, "Security-Verify");
            std::string expires = getHeader(msg, "Expires");
            std::string user    = extractUserFromHdr(from);

            if (verbose) {
                std::cout << "[P-CSCF][" << (is_protected ? "ESP" : "CLR")
                          << ":" << ntohs(peer.sin_port) << "] " << first_line
                          << " (" << user << ")" << std::endl;
            }

            if (first_line.rfind("REGISTER ", 0) == 0) {
                if (!is_protected) {
                    // Allocate unique server SPIs per UE
                    uint32_t spi_c = next_spi++;
                    uint32_t spi_s = next_spi++;
                    std::ostringstream ss;
                    ss << "ipsec-3gpp;q=0.1;prot=esp;mod=trans;alg=hmac-sha-1-96;ealg=aes-cbc"
                       << ";spi-c=" << spi_c << ";spi-s=" << spi_s
                       << ";port-c=" << kProtPortC << ";port-s=" << kProtPortS;
                    user_sec_server[user] = ss.str();

                    std::ostringstream resp;
                    resp << "SIP/2.0 401 Unauthorized\r\n"
                         << "Via: " << via << "\r\n"
                         << "From: " << from << "\r\n"
                         << "To: " << ensureToTag(to, "r" + std::to_string(tag_seq++)) << "\r\n"
                         << "Call-ID: " << call_id << "\r\n"
                         << "CSeq: " << cseq << "\r\n"
                         << "WWW-Authenticate: Digest realm=\"ims.test\", "
                            "nonce=\"1122334455667788\", algorithm=MD5, qop=\"auth\"\r\n"
                         << "Security-Server: " << ss.str() << "\r\n"
                         << "Content-Length: 0\r\n\r\n";
                    sendSip(fds[i].fd, peer, resp.str());
                } else {
                    auto it = user_sec_server.find(user);
                    bool ok_ver = (it != user_sec_server.end() && sec_ver == it->second);
                    bool is_unreg = (expires == "0");
                    bool ok_auth = is_unreg || (auth.find("response=") != std::string::npos);

                    if (ok_ver && ok_auth && !is_unreg) ++reg_ok;

                    std::ostringstream resp;
                    resp << (ok_ver && ok_auth ? "SIP/2.0 200 OK\r\n"
                                               : "SIP/2.0 403 Forbidden\r\n")
                         << "Via: " << via << "\r\n"
                         << "From: " << from << "\r\n"
                         << "To: " << ensureToTag(to, "r" + std::to_string(tag_seq++)) << "\r\n"
                         << "Call-ID: " << call_id << "\r\n"
                         << "CSeq: " << cseq << "\r\n"
                         << "Contact: " << getHeader(msg, "Contact")
                         << ";expires=" << (is_unreg ? "0" : "3600") << "\r\n"
                         << "Content-Length: 0\r\n\r\n";
                    sendSip(fds[i].fd, peer, resp.str());
                }
            } else if (first_line.rfind("INVITE ", 0) == 0 && is_protected) {
                ++inv_rx;
                std::string to_tagged = ensureToTag(to, "c" + std::to_string(tag_seq++));

                PendingInvite pi;
                pi.peer = peer;
                pi.via = via;
                pi.from = from;
                pi.to = to_tagged;
                pi.call_id = call_id;
                pi.cseq = cseq;
                pi.has_text_m = (msg.find("m=text ") != std::string::npos);
                pending_invites[call_id] = pi;

                std::ostringstream r100;
                r100 << "SIP/2.0 100 Trying\r\n"
                     << "Via: " << via << "\r\n"
                     << "From: " << from << "\r\n"
                     << "To: " << to << "\r\n"
                     << "Call-ID: " << call_id << "\r\n"
                     << "CSeq: " << cseq << "\r\n"
                     << "Content-Length: 0\r\n\r\n";
                sendSip(s_prot, peer, r100.str());

                std::ostringstream r180;
                r180 << "SIP/2.0 180 Ringing\r\n"
                     << "Via: " << via << "\r\n"
                     << "From: " << from << "\r\n"
                     << "To: " << to_tagged << "\r\n"
                     << "Call-ID: " << call_id << "\r\n"
                     << "CSeq: " << cseq << "\r\n"
                     << "Contact: <sip:" << kIp << ":" << kProtPortS << ">\r\n"
                     << "Record-Route: <sip:" << kIp << ":" << kProtPortS << ";lr>\r\n"
                     << "Require: 100rel\r\n"
                     << "RSeq: 1\r\n"
                     << "Content-Length: 0\r\n\r\n";
                sendSip(s_prot, peer, r180.str());
            } else if (first_line.rfind("PRACK ", 0) == 0 && is_protected) {
                ++prack_rx;
                std::ostringstream rprack;
                rprack << "SIP/2.0 200 OK\r\n"
                       << "Via: " << via << "\r\n"
                       << "From: " << from << "\r\n"
                       << "To: " << to << "\r\n"
                       << "Call-ID: " << call_id << "\r\n"
                       << "CSeq: " << cseq << "\r\n"
                       << "Content-Length: 0\r\n\r\n";
                sendSip(s_prot, peer, rprack.str());

                auto it = pending_invites.find(call_id);
                if (it != pending_invites.end()) {
                    const PendingInvite &pi = it->second;
                    std::string sdp =
                        "v=0\r\n"
                        "o=- 1000 1000 IN IP4 127.0.0.2\r\n"
                        "s=mock_pcscf\r\n"
                        "c=IN IP4 127.0.0.2\r\n"
                        "t=0 0\r\n"
                        "m=audio 49000 RTP/AVP 0\r\n"
                        "a=rtpmap:0 PCMU/8000\r\n"
                        "a=sendrecv\r\n";
                    if (pi.has_text_m) {
                        sdp += "m=text 0 RTP/AVP 100\r\n";
                    }

                    std::ostringstream r200;
                    r200 << "SIP/2.0 200 OK\r\n"
                         << "Via: " << pi.via << "\r\n"
                         << "From: " << pi.from << "\r\n"
                         << "To: " << pi.to << "\r\n"
                         << "Call-ID: " << pi.call_id << "\r\n"
                         << "CSeq: " << pi.cseq << "\r\n"
                         << "Contact: <sip:" << kIp << ":" << kProtPortS << ">\r\n"
                         << "Record-Route: <sip:" << kIp << ":" << kProtPortS << ";lr>\r\n"
                         << "Content-Type: application/sdp\r\n"
                         << "Content-Length: " << sdp.size() << "\r\n\r\n"
                         << sdp;
                    sendSip(s_prot, pi.peer, r200.str());
                    pending_invites.erase(it);
                }
            } else if (first_line.rfind("BYE ", 0) == 0 && is_protected) {
                ++bye_rx;
                std::ostringstream rbye;
                rbye << "SIP/2.0 200 OK\r\n"
                     << "Via: " << via << "\r\n"
                     << "From: " << from << "\r\n"
                     << "To: " << to << "\r\n"
                     << "Call-ID: " << call_id << "\r\n"
                     << "CSeq: " << cseq << "\r\n"
                     << "Content-Length: 0\r\n\r\n";
                sendSip(s_prot, peer, rbye.str());
            }
        }
    }

    std::cout << "\n[P-CSCF SUMMARY] reg_200=" << reg_ok
              << " invite_rx=" << inv_rx
              << " prack_rx=" << prack_rx
              << " bye_rx=" << bye_rx << std::endl;

    ::close(s_unprot);
    ::close(s_prot);
    return 0;
}
