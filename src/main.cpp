#include "ipsec_module.hpp"
#include "xfrm_manager.hpp"

#include <pjsua2.hpp>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace pj;
using Clock = std::chrono::steady_clock;

static std::atomic<bool> g_stop{false};
static void handleSignal(int) { g_stop.store(true); }

struct UserEntry {
    std::string username;
    std::string auth_user;
    std::string password;
    std::string domain;
    std::vector<uint8_t> ik;
    std::vector<uint8_t> ck;
};

struct GenConfig {
    std::string mode = "call";              // "register" or "call"
    std::string local_ip = "127.0.0.1";
    std::string remote_ip = "127.0.0.2";
    uint16_t remote_port = 5060;
    std::string domain = "ims.test";
    std::string user_prefix = "ue";
    std::string password = "secret123";
    std::string callee = "callee";
    std::string users_csv;

    int users = 5;
    bool users_explicit = false;
    double reg_rate = 10.0;                 // REGISTERs per second
    double cps = 2.0;                       // INVITEs per second (call mode)
    int duration_sec = 10;                  // Traffic phase duration
    int call_hold_ms = 2000;                // Auto-BYE hold time after CONFIRMED
    int threads = 4;

    uint16_t base_unprot_port = 5060;
    uint16_t base_ipsec_port = 50600;       // 2 ports per UE: port-c, port-s
    uint32_t base_ue_spi = 0x10000;         // 2 SPIs per UE: spi-c, spi-s
    uint32_t base_reqid = 1000;             // 4 reqids per UE
    unsigned rtp_port_start = 10000;
    unsigned rtp_port_range = 30000;

    bool use_ipsec = true;
    bool loopback_test = false;
    std::string ipsec_alg = "hmac-sha-1-96";
    std::string ipsec_ealg = "aes-cbc";
    std::string ik_hex = "0102030405060708090a0b0c0d0e0f1000000000";
    std::string ck_hex = "1112131415161718191a1b1c1d1e1f20";

    int log_level = 1;
};

struct TrafficStats {
    std::atomic<int> reg_ok{0};
    std::atomic<int> reg_fail{0};
    std::atomic<int> calls_started{0};
    std::atomic<int> calls_early_180{0};
    std::atomic<int> calls_confirmed{0};
    std::atomic<int> calls_active{0};
    std::atomic<int> calls_ended{0};
    std::atomic<int> calls_failed{0};

    std::mutex lat_mtx;
    std::vector<double> early_lat_ms;
    std::vector<double> setup_lat_ms;

    void recordEarly(double ms) {
        std::lock_guard<std::mutex> lock(lat_mtx);
        early_lat_ms.push_back(ms);
    }
    void recordSetup(double ms) {
        std::lock_guard<std::mutex> lock(lat_mtx);
        setup_lat_ms.push_back(ms);
    }
};

static int64_t nowUs() {
    return std::chrono::duration_cast<std::chrono::microseconds>(
               Clock::now().time_since_epoch())
        .count();
}

static bool parseHex(const std::string &in, std::vector<uint8_t> &out) {
    std::string s = in;
    if (s.rfind("0x", 0) == 0 || s.rfind("0X", 0) == 0) s = s.substr(2);
    if (s.size() % 2 != 0) return false;
    out.clear();
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        try {
            uint8_t b = static_cast<uint8_t>(std::stoul(s.substr(i, 2), nullptr, 16));
            out.push_back(b);
        } catch (...) {
            return false;
        }
    }
    return true;
}

static std::string trimStr(const std::string &s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

static bool loadUsersCsv(const std::string &path, const GenConfig &cfg,
                         const std::vector<uint8_t> &def_ik,
                         const std::vector<uint8_t> &def_ck,
                         std::vector<UserEntry> &out) {
    std::ifstream f(path);
    if (!f.is_open()) {
        std::cerr << "[FAIL] Cannot open CSV file: " << path << std::endl;
        return false;
    }

    std::string line;
    int lineno = 0;
    while (std::getline(f, line)) {
        ++lineno;
        line = trimStr(line);
        if (line.empty() || line[0] == '#') continue;

        std::vector<std::string> cols;
        std::stringstream ss(line);
        std::string item;
        while (std::getline(ss, item, ',')) cols.push_back(trimStr(item));

        if (lineno == 1 && !cols.empty() && cols[0] == "username") continue; // Skip header
        if (cols.size() < 2) {
            std::cerr << "[FAIL] CSV line " << lineno
                      << " needs at least username,password" << std::endl;
            return false;
        }

        UserEntry u;
        u.username  = cols[0];
        u.password  = cols[1];
        u.auth_user = (cols.size() >= 3 && !cols[2].empty()) ? cols[2] : u.username;
        u.domain    = (cols.size() >= 4 && !cols[3].empty()) ? cols[3] : cfg.domain;
        u.ik        = def_ik;
        u.ck        = def_ck;

        if (cols.size() >= 5 && !cols[4].empty()) {
            if (!parseHex(cols[4], u.ik)) {
                std::cerr << "[FAIL] Invalid ik_hex on CSV line " << lineno << std::endl;
                return false;
            }
        }
        if (cols.size() >= 6 && !cols[5].empty()) {
            if (!parseHex(cols[5], u.ck)) {
                std::cerr << "[FAIL] Invalid ck_hex on CSV line " << lineno << std::endl;
                return false;
            }
        }
        out.push_back(std::move(u));
    }
    return !out.empty();
}

static void printLatencyLine(const std::string &label, std::vector<double> vals) {
    if (vals.empty()) {
        std::cout << label << " n=0\n";
        return;
    }
    std::sort(vals.begin(), vals.end());
    double sum = 0.0;
    for (double v : vals) sum += v;
    auto pct = [&](double p) -> double {
        size_t idx = static_cast<size_t>((p / 100.0) * (vals.size() - 1));
        return vals[idx];
    };
    std::cout << std::fixed << std::setprecision(2)
              << label << " n=" << vals.size()
              << " avg=" << (sum / vals.size()) << "ms"
              << " p50=" << pct(50.0) << "ms"
              << " p95=" << pct(95.0) << "ms"
              << " p99=" << pct(99.0) << "ms"
              << " max=" << vals.back() << "ms\n";
}

class GenCall : public Call {
public:
    TrafficStats &stats;
    int64_t start_us = 0;
    std::atomic<bool> saw_early{false};
    std::atomic<bool> confirmed{false};
    std::atomic<bool> hangup_sent{false};
    std::atomic<bool> disconnected{false};
    std::atomic<int64_t> confirmed_us{0};
    std::atomic<int64_t> disconnected_us{0};

    GenCall(Account &acc, TrafficStats &st, int call_id = PJSUA_INVALID_ID)
        : Call(acc, call_id), stats(st), start_us(nowUs()) {}

    void onCallState(OnCallStateParam &prm) override {
        PJ_UNUSED_ARG(prm);
        CallInfo ci = getInfo();
        int64_t now = nowUs();
        if (ci.state == PJSIP_INV_STATE_EARLY && !saw_early.exchange(true)) {
            stats.calls_early_180++;
            stats.recordEarly((now - start_us) / 1000.0);
        } else if (ci.state == PJSIP_INV_STATE_CONFIRMED && !confirmed.exchange(true)) {
            confirmed_us.store(now);
            stats.calls_confirmed++;
            stats.calls_active++;
            stats.recordSetup((now - start_us) / 1000.0);
        } else if (ci.state == PJSIP_INV_STATE_DISCONNECTED && !disconnected.exchange(true)) {
            disconnected_us.store(now);
            if (confirmed.load()) {
                stats.calls_active--;
                stats.calls_ended++;
            } else {
                stats.calls_failed++;
            }
        }
    }
};

class GenAccount : public Account {
public:
    std::string username;
    std::string domain;
    TrafficStats &stats;
    std::atomic<int> reg_status{0};
    std::atomic<bool> counted_ok{false};
    std::atomic<bool> counted_fail{false};

    GenAccount(std::string user, std::string dom, TrafficStats &st)
        : username(std::move(user)), domain(std::move(dom)), stats(st) {}

    void onRegState(OnRegStateParam &prm) override {
        PJ_UNUSED_ARG(prm);
        AccountInfo ai = getInfo();
        reg_status.store(ai.regStatus);
        if (ai.regStatus == 200) {
            if (!counted_ok.exchange(true)) stats.reg_ok++;
        } else if (ai.regStatus >= 300 && ai.regStatus != 401 && ai.regStatus != 407) {
            if (!counted_fail.exchange(true)) stats.reg_fail++;
        }
    }
};

static void printUsage(const char *prog) {
    std::cout
        << "Usage: sudo " << prog << " [options]\n"
        << "  --mode <register|call>   Traffic mode (default: call)\n"
        << "  --users <N>              Number of simulated UEs (default: 5)\n"
        << "  --users-csv <file>       CSV: username,password[,auth_user[,domain[,ik_hex[,ck_hex]]]]\n"
        << "  --reg-rate <R>           REGISTERs per second (default: 10)\n"
        << "  --cps <C>                Calls per second in call mode (default: 2)\n"
        << "  --duration <sec>         Traffic run duration in seconds (default: 10)\n"
        << "  --call-hold <ms>         Call hold time before BYE (default: 2000)\n"
        << "  --threads <N>            PJSIP worker threads (default: 4)\n"
        << "  --local-ip <ip>          UE local IPv4 (default: 127.0.0.1)\n"
        << "  --remote-ip <ip>         P-CSCF/SIP server IPv4 (default: 127.0.0.2)\n"
        << "  --remote-port <port>     Unprotected server port (default: 5060)\n"
        << "  --domain <dom>           SIP/IMS domain (default: ims.test)\n"
        << "  --user-prefix <pfx>      Username prefix when not using CSV (default: ue)\n"
        << "  --callee <user>          Target callee user (default: callee)\n"
        << "  --password <pwd>         Default Digest password (default: secret123)\n"
        << "  --ipsec-alg <alg>        hmac-sha-1-96 | hmac-md5-96 (default: hmac-sha-1-96)\n"
        << "  --ipsec-ealg <ealg>      null | aes-cbc | des-ede3-cbc (default: aes-cbc)\n"
        << "  --ik-hex <hex>           Default IPsec integrity key in hex\n"
        << "  --ck-hex <hex>           Default IPsec encryption key in hex\n"
        << "  --no-ipsec               Disable RFC 3329 IPsec (plain SIP + 100rel)\n"
        << "  --loopback-test          Install peer loopback XFRM policies (local mock_pcscf)\n"
        << "  --log-level <0-5>        PJSIP log verbosity (default: 1)\n";
}

static bool parseArgs(int argc, char **argv, GenConfig &cfg) {
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto needVal = [&](const std::string &flag) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << flag << std::endl;
                return "";
            }
            return argv[++i];
        };

        if (a == "--help" || a == "-h") { printUsage(argv[0]); return false; }
        else if (a == "--mode")          cfg.mode = needVal(a);
        else if (a == "--users")         { cfg.users = std::stoi(needVal(a)); cfg.users_explicit = true; }
        else if (a == "--users-csv")     cfg.users_csv = needVal(a);
        else if (a == "--reg-rate")      cfg.reg_rate = std::stod(needVal(a));
        else if (a == "--cps")           cfg.cps = std::stod(needVal(a));
        else if (a == "--duration")      cfg.duration_sec = std::stoi(needVal(a));
        else if (a == "--call-hold")     cfg.call_hold_ms = std::stoi(needVal(a));
        else if (a == "--threads")       cfg.threads = std::stoi(needVal(a));
        else if (a == "--local-ip")      cfg.local_ip = needVal(a);
        else if (a == "--remote-ip")     cfg.remote_ip = needVal(a);
        else if (a == "--remote-port")   cfg.remote_port = static_cast<uint16_t>(std::stoi(needVal(a)));
        else if (a == "--domain")        cfg.domain = needVal(a);
        else if (a == "--user-prefix")   cfg.user_prefix = needVal(a);
        else if (a == "--callee")        cfg.callee = needVal(a);
        else if (a == "--password")      cfg.password = needVal(a);
        else if (a == "--ipsec-alg")     cfg.ipsec_alg = needVal(a);
        else if (a == "--ipsec-ealg")    cfg.ipsec_ealg = needVal(a);
        else if (a == "--ik-hex")        cfg.ik_hex = needVal(a);
        else if (a == "--ck-hex")        cfg.ck_hex = needVal(a);
        else if (a == "--no-ipsec")      cfg.use_ipsec = false;
        else if (a == "--loopback-test") cfg.loopback_test = true;
        else if (a == "--log-level")     cfg.log_level = std::stoi(needVal(a));
        else {
            std::cerr << "Unknown argument: " << a << std::endl;
            return false;
        }
    }
    return true;
}

static std::string makeUsername(const std::string &prefix, int idx) {
    std::ostringstream oss;
    oss << prefix << std::setw(4) << std::setfill('0') << (idx + 1);
    return oss.str();
}

int main(int argc, char **argv) {
    GenConfig cfg;
    if (!parseArgs(argc, argv, cfg)) return 1;

    std::vector<uint8_t> def_ik, def_ck;
    if (!parseHex(cfg.ik_hex, def_ik) || !parseHex(cfg.ck_hex, def_ck)) {
        std::cerr << "[FAIL] Invalid --ik-hex or --ck-hex format." << std::endl;
        return 1;
    }

    std::vector<UserEntry> user_list;
    if (!cfg.users_csv.empty()) {
        if (!loadUsersCsv(cfg.users_csv, cfg, def_ik, def_ck, user_list)) return 1;
        if (cfg.users_explicit && static_cast<size_t>(cfg.users) < user_list.size()) {
            user_list.resize(static_cast<size_t>(cfg.users));
        }
        cfg.users = static_cast<int>(user_list.size());
    } else {
        user_list.reserve(static_cast<size_t>(cfg.users));
        for (int i = 0; i < cfg.users; ++i) {
            UserEntry u;
            u.username = makeUsername(cfg.user_prefix, i);
            u.auth_user = u.username;
            u.password = cfg.password;
            u.domain = cfg.domain;
            u.ik = def_ik;
            u.ck = def_ck;
            user_list.push_back(std::move(u));
        }
    }

    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

    XfrmManager xfrm;
    if (cfg.use_ipsec) {
        std::string err;
        if (!xfrm.open(err)) {
            std::cerr << "[FAIL] XFRM open failed (run with sudo): " << err << std::endl;
            return 1;
        }
    }

    TrafficStats stats;
    Endpoint ep;
    IpsecModule ipsec(xfrm);

    try {
        ep.libCreate();

        int est_concurrent = static_cast<int>(cfg.cps * (cfg.call_hold_ms / 1000.0 + 3.0)) * 2;
        EpConfig ep_cfg;
        ep_cfg.uaConfig.maxCalls = static_cast<unsigned>(
            std::min(1800, std::max({128, cfg.users * 4, est_concurrent})));
        ep_cfg.uaConfig.threadCnt = static_cast<unsigned>(std::max(1, cfg.threads));
        ep_cfg.logConfig.level = cfg.log_level;
        ep_cfg.logConfig.consoleLevel = cfg.log_level;
        ep.libInit(ep_cfg);
        ep.audDevManager().setNullDev();

        TransportConfig tc_unprot;
        tc_unprot.boundAddress = cfg.local_ip;
        tc_unprot.port = cfg.base_unprot_port;
        TransportId tid_unprot = ep.transportCreate(PJSIP_TRANSPORT_UDP, tc_unprot);

        if (cfg.use_ipsec) {
            if (!ipsec.registerWithPjsip()) {
                std::cerr << "[FAIL] Could not register IpsecModule." << std::endl;
                ep.libDestroy();
                return 1;
            }
        }

        ep.libStart();

        std::cout << "=== SIP Traffic Generator ===\n"
                  << "Mode=" << cfg.mode
                  << " | Users=" << cfg.users
                  << " | IPsec=" << (cfg.use_ipsec ? (cfg.ipsec_alg + "/" + cfg.ipsec_ealg) : "OFF")
                  << " | 100rel=MANDATORY"
                  << " | Target=" << cfg.remote_ip << ":" << cfg.remote_port
                  << " | CPS=" << cfg.cps
                  << " | Hold=" << cfg.call_hold_ms << "ms"
                  << " | Duration=" << cfg.duration_sec << "s\n";

        {
            std::vector<std::unique_ptr<GenAccount>> accounts;
            accounts.reserve(static_cast<size_t>(cfg.users));

            // --- STAGE 1: Provision & Register UEs ---
            std::cout << "[STAGE 1] Registering " << cfg.users << " UEs..." << std::endl;
            auto reg_interval = std::chrono::microseconds(
                static_cast<int64_t>(1000000.0 / std::max(0.1, cfg.reg_rate)));
            auto next_reg_tp = Clock::now();

            for (int i = 0; i < cfg.users && !g_stop.load(); ++i) {
                const UserEntry &u = user_list[static_cast<size_t>(i)];

                TransportId tid_c = PJSUA_INVALID_ID;
                TransportId tid_s = PJSUA_INVALID_ID;
                uint16_t port_c = static_cast<uint16_t>(cfg.base_ipsec_port + 2 * i);
                uint16_t port_s = static_cast<uint16_t>(cfg.base_ipsec_port + 2 * i + 1);

                if (cfg.use_ipsec) {
                    TransportConfig tc_c;
                    tc_c.boundAddress = cfg.local_ip;
                    tc_c.port = port_c;
                    tid_c = ep.transportCreate(PJSIP_TRANSPORT_UDP, tc_c);

                    TransportConfig tc_s;
                    tc_s.boundAddress = cfg.local_ip;
                    tc_s.port = port_s;
                    tid_s = ep.transportCreate(PJSIP_TRANSPORT_UDP, tc_s);
                }

                AccountConfig acfg;
                acfg.idUri = "sip:" + u.username + "@" + u.domain;
                acfg.regConfig.registrarUri = "sip:" + u.domain;
                acfg.regConfig.registerOnAdd = false;
                acfg.regConfig.timeoutSec = 3600;
                acfg.sipConfig.transportId = tid_unprot;
                acfg.sipConfig.proxies.push_back(
                    "sip:" + cfg.remote_ip + ":" + std::to_string(cfg.remote_port) + ";lr");
                acfg.callConfig.prackUse = PJSUA_100REL_MANDATORY;
                acfg.natConfig.udpKaIntervalSec = 0;

                // Randomized wide RTP port range prevents bind() collisions at high CPS
                acfg.mediaConfig.transportConfig.boundAddress = cfg.local_ip;
                acfg.mediaConfig.transportConfig.port = cfg.rtp_port_start;
                acfg.mediaConfig.transportConfig.portRange = cfg.rtp_port_range;
                acfg.mediaConfig.transportConfig.randomizePort = true;

                acfg.sipConfig.authCreds.push_back(
                    AuthCredInfo("digest", "*", u.auth_user, 0, u.password));

                auto acc = std::make_unique<GenAccount>(u.username, u.domain, stats);
                acc->create(acfg);

                if (cfg.use_ipsec) {
                    IpsecUserSession sess;
                    sess.acc_id = acc->getId();
                    sess.username = u.username;
                    sess.tid_port_c = tid_c;
                    sess.tid_port_s = tid_s;
                    sess.sec_client_alg = cfg.ipsec_alg;
                    sess.sec_client_ealg = cfg.ipsec_ealg;

                    sess.params.local_ip = cfg.local_ip;
                    sess.params.remote_ip = cfg.remote_ip;
                    sess.params.ue_port_c = port_c;
                    sess.params.ue_port_s = port_s;
                    sess.params.ue_spi_c = cfg.base_ue_spi + static_cast<uint32_t>(2 * i);
                    sess.params.ue_spi_s = cfg.base_ue_spi + static_cast<uint32_t>(2 * i + 1);
                    sess.params.ip_proto = IPPROTO_UDP;
                    sess.params.reqid_base = cfg.base_reqid + static_cast<uint32_t>(4 * i);
                    sess.params.loopback_peer_policies = cfg.loopback_test;
                    sess.params.ik = u.ik;
                    sess.params.ck = u.ck;
                    ipsec.addSession(sess);
                }

                acc->setRegistration(true);
                accounts.push_back(std::move(acc));

                next_reg_tp += reg_interval;
                std::this_thread::sleep_until(next_reg_tp);
            }

            // Wait up to 8 seconds for registrations to complete
            for (int w = 0; w < 80 && !g_stop.load(); ++w) {
                if (stats.reg_ok.load() + stats.reg_fail.load() >= cfg.users) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            std::cout << "[STAGE 1 DONE] reg_ok=" << stats.reg_ok.load()
                      << "/" << cfg.users << " reg_fail=" << stats.reg_fail.load() << std::endl;

            std::vector<GenAccount*> ready_accs;
            for (auto &a : accounts) {
                if (a->reg_status.load() == 200) ready_accs.push_back(a.get());
            }

            // --- STAGE 2: Traffic Phase ---
            std::vector<GenCall*> calls;
            auto start_tp = Clock::now();
            auto end_tp = start_tp + std::chrono::seconds(cfg.duration_sec);
            auto next_call_tp = start_tp;
            auto next_stat_tp = start_tp + std::chrono::seconds(1);
            auto call_interval = std::chrono::microseconds(
                static_cast<int64_t>(1000000.0 / std::max(0.1, cfg.cps)));
            size_t rr_idx = 0;
            const int64_t hold_us = static_cast<int64_t>(cfg.call_hold_ms) * 1000;

            auto manageCalls = [&](bool force_hangup_all) {
                int64_t now = nowUs();
                for (auto it = calls.begin(); it != calls.end(); ) {
                    GenCall *c = *it;
                    if (!c->disconnected.load() && !c->hangup_sent.load()) {
                        bool expired = c->confirmed.load() &&
                                       (now - c->confirmed_us.load() >= hold_us);
                        if (expired || force_hangup_all) {
                            c->hangup_sent.store(true);
                            try {
                                CallOpParam hprm;
                                c->hangup(hprm);
                            } catch (...) {}
                        }
                    }
                    if (c->disconnected.load() && (now - c->disconnected_us.load() >= 250000)) {
                        delete c;
                        it = calls.erase(it);
                    } else {
                        ++it;
                    }
                }
            };

            if (cfg.mode == "call" && ready_accs.empty()) {
                std::cerr << "[WARN] No registered accounts available for call traffic." << std::endl;
            } else {
                std::cout << "[STAGE 2] Running " << cfg.mode << " traffic for "
                          << cfg.duration_sec << "s (Ctrl+C to stop)..." << std::endl;

                while (!g_stop.load() && Clock::now() < end_tp) {
                    auto now = Clock::now();

                    if (cfg.mode == "call") {
                        while (now >= next_call_tp && !g_stop.load()) {
                            GenAccount *caller = ready_accs[rr_idx++ % ready_accs.size()];
                            std::string dst_uri = "sip:" + cfg.callee + "@" + caller->domain;
                            auto *call = new GenCall(*caller, stats);
                            CallOpParam prm(true);
                            prm.opt.audioCount = 1;
                            prm.opt.videoCount = 0;
                            prm.opt.textCount = 0; // Disable unused T.140 text RTP stream
                            try {
                                call->makeCall(dst_uri, prm);
                                stats.calls_started++;
                                calls.push_back(call);
                            } catch (Error &) {
                                stats.calls_failed++;
                                delete call;
                            }
                            next_call_tp += call_interval;
                        }
                    }

                    manageCalls(false);

                    if (now >= next_stat_tp) {
                        std::cout << "[STATS] reg_ok=" << stats.reg_ok.load() << "/" << cfg.users
                                  << " | started=" << stats.calls_started.load()
                                  << " early180=" << stats.calls_early_180.load()
                                  << " confirmed=" << stats.calls_confirmed.load()
                                  << " active=" << stats.calls_active.load()
                                  << " ended=" << stats.calls_ended.load()
                                  << " failed=" << stats.calls_failed.load() << std::endl;
                        next_stat_tp += std::chrono::seconds(1);
                    }

                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                }
            }

            // --- STAGE 3: Graceful Call Drain & Teardown ---
            std::cout << "[STAGE 3] Draining active calls & tearing down..." << std::endl;
            for (int d = 0; d < 40 && !calls.empty(); ++d) {
                manageCalls(true);
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            for (GenCall *c : calls) delete c;
            calls.clear();

            accounts.clear();
            std::this_thread::sleep_for(std::chrono::milliseconds(400));
        }

        ipsec.cleanupAllSessions();
        ipsec.unregisterFromPjsip();
        ep.libDestroy();
    } catch (Error &e) {
        std::cerr << "[FATAL] PJSIP Error: " << e.info() << std::endl;
        ipsec.cleanupAllSessions();
        ipsec.unregisterFromPjsip();
        ep.libDestroy();
        return 1;
    }

    std::cout << "=== FINAL SUMMARY ===\n"
              << "REGISTER: ok=" << stats.reg_ok.load()
              << " fail=" << stats.reg_fail.load() << "\n"
              << "CALLS:    started=" << stats.calls_started.load()
              << " early180=" << stats.calls_early_180.load()
              << " confirmed=" << stats.calls_confirmed.load()
              << " ended=" << stats.calls_ended.load()
              << " failed=" << stats.calls_failed.load() << "\n";
    printLatencyLine("LATENCY (INVITE->180):", stats.early_lat_ms);
    printLatencyLine("LATENCY (INVITE->200):", stats.setup_lat_ms);
    return 0;
}
