#include "ipsec_module.hpp"
#include "xfrm_manager.hpp"

#include <pjsua2.hpp>
#include <atomic>
#include <chrono>
#include <iostream>
#include <netinet/in.h>
#include <thread>

using namespace pj;

class Phase3Call : public Call {
public:
    std::atomic<bool> confirmed{false};
    std::atomic<bool> disconnected{false};

    Phase3Call(Account &acc, int call_id = PJSUA_INVALID_ID) : Call(acc, call_id) {}

    void onCallState(OnCallStateParam &prm) override {
        PJ_UNUSED_ARG(prm);
        CallInfo ci = getInfo();
        std::cout << "[UE CALL] " << ci.stateText
                  << " (lastStatus=" << ci.lastStatusCode << ")" << std::endl;
        if (ci.state == PJSIP_INV_STATE_CONFIRMED) confirmed = true;
        if (ci.state == PJSIP_INV_STATE_DISCONNECTED) disconnected = true;
    }
};

class Phase3Account : public Account {
public:
    std::atomic<int> regStatus{0};

    void onRegState(OnRegStateParam &prm) override {
        PJ_UNUSED_ARG(prm);
        AccountInfo ai = getInfo();
        regStatus = ai.regStatus;
        std::cout << "[UE REG] " << ai.uri << " -> " << ai.regStatus << std::endl;
    }
};

int main(int argc, char **argv) {
    bool hold = (argc > 1 && std::string(argv[1]) == "--hold");

    XfrmManager xfrm;
    std::string err;
    if (!xfrm.open(err)) {
        std::cerr << "[FAIL] XFRM open: " << err << std::endl;
        return 1;
    }

    int rc = 1;
    Endpoint ep;
    IpsecModule ipsec(xfrm);

    try {
        ep.libCreate();

        EpConfig ep_cfg;
        ep_cfg.uaConfig.maxCalls = 32;
        ep_cfg.uaConfig.threadCnt = 2;
        ep_cfg.logConfig.level = 4;
        ep_cfg.logConfig.consoleLevel = 4;
        ep.libInit(ep_cfg);
        ep.audDevManager().setNullDev();

        TransportConfig tc_unprot;
        tc_unprot.boundAddress = "127.0.0.1";
        tc_unprot.port = 5060;
        TransportId tid_unprot = ep.transportCreate(PJSIP_TRANSPORT_UDP, tc_unprot);

        TransportConfig tc_port_c;
        tc_port_c.boundAddress = "127.0.0.1";
        tc_port_c.port = 50600;
        TransportId tid_port_c = ep.transportCreate(PJSIP_TRANSPORT_UDP, tc_port_c);

        TransportConfig tc_port_s;
        tc_port_s.boundAddress = "127.0.0.1";
        tc_port_s.port = 50601;
        TransportId tid_port_s = ep.transportCreate(PJSIP_TRANSPORT_UDP, tc_port_s);

        if (!ipsec.registerWithPjsip()) {
            std::cerr << "[FAIL] Failed to register IpsecModule." << std::endl;
            ep.libDestroy();
            return 1;
        }

        ep.libStart();

        {
            IpsecUserSession sess;
            sess.username = "ue001";
            sess.tid_port_c = tid_port_c;
            sess.tid_port_s = tid_port_s;
            sess.sec_client_alg = "hmac-sha-1-96";
            sess.sec_client_ealg = "aes-cbc";

            sess.params.local_ip = "127.0.0.1";
            sess.params.remote_ip = "127.0.0.2";
            sess.params.ue_port_c = 50600;
            sess.params.ue_port_s = 50601;
            sess.params.ue_spi_c = 0x1001;
            sess.params.ue_spi_s = 0x1002;
            sess.params.ip_proto = IPPROTO_UDP;
            sess.params.reqid_base = 200;
            sess.params.loopback_peer_policies = true;
            sess.params.ik = {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,
                              0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x00,0x00,0x00,0x00};
            sess.params.ck = {0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,
                              0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20};

            AccountConfig acfg;
            acfg.idUri = "sip:ue001@ims.test";
            acfg.regConfig.registrarUri = "sip:ims.test";
            acfg.sipConfig.transportId = tid_unprot;
            acfg.sipConfig.proxies.push_back("sip:127.0.0.2:5060;lr");
            acfg.callConfig.prackUse = PJSUA_100REL_MANDATORY;

            AuthCredInfo cred("digest", "ims.test", "ue001", 0, "secret123");
            acfg.sipConfig.authCreds.push_back(cred);

            Phase3Account acc;
            sess.acc_id = 0;
            ipsec.addSession(sess);

            acc.create(acfg);

            for (int i = 0; i < 50 && acc.regStatus.load() != 200; ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }

            if (acc.regStatus.load() != 200 || !ipsec.isSessionEstablished("ue001")) {
                std::cerr << "[FAIL] Registration over IPsec did not reach 200 OK (status="
                          << acc.regStatus.load() << ")" << std::endl;
            } else {
                std::cout << "[OK] REGISTER succeeded over IPsec ESP!" << std::endl;

                auto *call = new Phase3Call(acc);
                CallOpParam prm(true);
                prm.opt.audioCount = 1;
                prm.opt.videoCount = 0;
                call->makeCall("sip:callee@ims.test", prm);

                for (int i = 0; i < 50 && !call->confirmed.load(); ++i) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }

                if (!call->confirmed.load()) {
                    std::cerr << "[FAIL] Call did not reach CONFIRMED over IPsec + 100rel." << std::endl;
                } else {
                    std::this_thread::sleep_for(std::chrono::milliseconds(500));
                    ep.hangupAllCalls();
                    for (int i = 0; i < 30 && !call->disconnected.load(); ++i) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(100));
                    }
                    rc = 0;
                }
                delete call;

                if (rc == 0 && hold) {
                    std::cout << "[HOLD] Run 'sudo ip -s xfrm state' in another terminal, "
                                 "then press Enter to clean up..." << std::endl;
                    std::cin.get();
                }
            }
        } // Phase3Account destroyed cleanly here while Endpoint is still alive

        ipsec.cleanupAllSessions();
        ipsec.unregisterFromPjsip();
        ep.libDestroy();
    } catch (Error &e) {
        std::cerr << "[FAIL] PJSIP Error: " << e.info() << std::endl;
        ipsec.cleanupAllSessions();
        ipsec.unregisterFromPjsip();
        ep.libDestroy();
        return 1;
    }

    if (rc == 0) {
        std::cout << "[PASS] Phase 3 completed cleanly." << std::endl;
    }
    return rc;
}
