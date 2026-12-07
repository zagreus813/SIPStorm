#pragma once

#include "xfrm_manager.hpp"

#include <pjsua-lib/pjsua.h>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

struct IpsecUserSession {
    int acc_id = PJSUA_INVALID_ID;
    std::string username;

    pjsua_transport_id tid_port_c = PJSUA_INVALID_ID;
    pjsua_transport_id tid_port_s = PJSUA_INVALID_ID;

    ImsIpsecParams params;

    // RFC 3329 advertised algorithms & captured Security-Server string
    std::string sec_client_alg = "hmac-sha-1-96";
    std::string sec_client_ealg = "aes-cbc";
    std::string security_verify_val;

    bool sa_installed = false;
};

class IpsecModule {
public:
    explicit IpsecModule(XfrmManager &xfrm);
    ~IpsecModule();

    bool registerWithPjsip();
    void unregisterFromPjsip();

    // Register a UE session before starting registration
    void addSession(const IpsecUserSession &session);
    void cleanupAllSessions();

    bool isSessionEstablished(const std::string &username);

    static bool parseSecurityServer(const std::string &hdr,
                                    uint32_t &spi_c, uint32_t &spi_s,
                                    uint16_t &port_c, uint16_t &port_s,
                                    std::string &alg, std::string &ealg);

private:
    static IpsecModule *instance_;
    XfrmManager &xfrm_;
    pjsip_module mod_{};
    bool registered_ = false;

    std::mutex mtx_;
    std::unordered_map<std::string, IpsecUserSession> sessions_;

    static pj_bool_t onRxResponseCb(pjsip_rx_data *rdata);
    static pj_status_t onTxRequestCb(pjsip_tx_data *tdata);

    pj_bool_t handleRxResponse(pjsip_rx_data *rdata);
    pj_status_t handleTxRequest(pjsip_tx_data *tdata);

    static std::string extractUsername(const pjsip_msg *msg);
    static bool mapAlgorithms(const std::string &sip_alg, const std::string &sip_ealg,
                              std::string &xfrm_auth, uint32_t &trunc_bits,
                              std::string &xfrm_crypt);
    static std::string buildSecurityClientHeader(const IpsecUserSession &s);
};
