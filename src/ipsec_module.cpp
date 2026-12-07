#include "ipsec_module.hpp"

#include <pjsua-lib/pjsua_internal.h>
#include <algorithm>
#include <cctype>
#include <iostream>
#include <sstream>

IpsecModule *IpsecModule::instance_ = nullptr;

namespace {

std::string trim(const std::string &s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

bool hasHeaderValue(const pjsip_msg *msg, const char *hdr_name, const char *needle) {
    pj_str_t name = pj_str(const_cast<char*>(hdr_name));
    pjsip_hdr *h = static_cast<pjsip_hdr*>(pjsip_msg_find_hdr_by_name(msg, &name, nullptr));
    char buf[512];
    while (h) {
        if (h->vptr && h->vptr->print_on) {
            int len = h->vptr->print_on(h, buf, sizeof(buf) - 1);
            if (len > 0) {
                buf[len] = '\0';
                if (toLower(std::string(buf, len)).find(toLower(needle)) != std::string::npos) {
                    return true;
                }
            }
        }
        h = static_cast<pjsip_hdr*>(pjsip_msg_find_hdr_by_name(msg, &name, h->next));
    }
    return false;
}

void addRequireTag(pjsip_tx_data *tdata, const char *tag) {
    auto *req = static_cast<pjsip_require_hdr*>(
        pjsip_msg_find_hdr(tdata->msg, PJSIP_H_REQUIRE, nullptr));
    if (req && req->count < PJSIP_GENERIC_ARRAY_MAX_COUNT) {
        pj_strdup2(tdata->pool, &req->values[req->count++], tag);
        return;
    }
    req = pjsip_require_hdr_create(tdata->pool);
    pj_strdup2(tdata->pool, &req->values[0], tag);
    req->count = 1;
    pjsip_msg_add_hdr(tdata->msg, reinterpret_cast<pjsip_hdr*>(req));
}
void addGenericHeader(pjsip_tx_data *tdata, const char *name_c, const std::string &val) {
    pj_str_t hname = pj_str(const_cast<char*>(name_c));
    pj_str_t hval;
    pj_strdup2(tdata->pool, &hval, val.c_str());
    pjsip_generic_string_hdr *hdr =
        pjsip_generic_string_hdr_create(tdata->pool, &hname, &hval);
    pjsip_msg_add_hdr(tdata->msg, reinterpret_cast<pjsip_hdr*>(hdr));
}

} // namespace

IpsecModule::IpsecModule(XfrmManager &xfrm) : xfrm_(xfrm) {
    mod_.name = pj_str(const_cast<char*>("mod-ims-ipsec"));
    mod_.id = -1;
    // Run before mod-tsx-layer on RX so XFRM SAs & route/transport switch are ready
    // BEFORE pjsip_regc auto-retries the authenticated REGISTER on 401.
    mod_.priority = PJSIP_MOD_PRIORITY_TRANSPORT_LAYER;
    mod_.on_rx_response = &IpsecModule::onRxResponseCb;
    mod_.on_tx_request  = &IpsecModule::onTxRequestCb;
}

IpsecModule::~IpsecModule() {
    cleanupAllSessions();
    unregisterFromPjsip();
}

bool IpsecModule::registerWithPjsip() {
    if (registered_) return true;
    instance_ = this;
    pj_status_t st = pjsip_endpt_register_module(pjsua_get_pjsip_endpt(), &mod_);
    registered_ = (st == PJ_SUCCESS);
    return registered_;
}

void IpsecModule::unregisterFromPjsip() {
    if (!registered_) return;
    pjsip_endpt_unregister_module(pjsua_get_pjsip_endpt(), &mod_);
    registered_ = false;
    if (instance_ == this) instance_ = nullptr;
}

void IpsecModule::addSession(const IpsecUserSession &session) {
    std::lock_guard<std::mutex> lock(mtx_);
    sessions_[session.username] = session;
}

void IpsecModule::cleanupAllSessions() {
    std::lock_guard<std::mutex> lock(mtx_);
    for (auto &kv : sessions_) {
        if (kv.second.sa_installed) {
            xfrm_.removeImsSession(kv.second.params);
            kv.second.sa_installed = false;
        }
    }
}

bool IpsecModule::isSessionEstablished(const std::string &username) {
    std::lock_guard<std::mutex> lock(mtx_);
    auto it = sessions_.find(username);
    return (it != sessions_.end() && it->second.sa_installed);
}

std::string IpsecModule::extractUsername(const pjsip_msg *msg) {
    auto *from = static_cast<pjsip_from_hdr*>(
        pjsip_msg_find_hdr(msg, PJSIP_H_FROM, nullptr));
    if (!from || !from->uri) return "";
    auto *uri = static_cast<pjsip_sip_uri*>(pjsip_uri_get_uri(from->uri));
    if (!uri) return "";
    if (!PJSIP_URI_SCHEME_IS_SIP(uri) && !PJSIP_URI_SCHEME_IS_SIPS(uri)) return "";
    return std::string(uri->user.ptr, uri->user.slen);
}

bool IpsecModule::parseSecurityServer(const std::string &hdr,
                                      uint32_t &spi_c, uint32_t &spi_s,
                                      uint16_t &port_c, uint16_t &port_s,
                                      std::string &alg, std::string &ealg) {
    bool got_sc = false, got_ss = false, got_pc = false, got_ps = false;
    alg = "hmac-sha-1-96";
    ealg = "null";

    std::stringstream ss(hdr);
    std::string token;
    while (std::getline(ss, token, ';')) {
        token = trim(token);
        auto eq = token.find('=');
        if (eq == std::string::npos) continue;

        std::string k = toLower(trim(token.substr(0, eq)));
        std::string v = trim(token.substr(eq + 1));

        try {
            if (k == "spi-c")       { spi_c  = static_cast<uint32_t>(std::stoul(v)); got_sc = true; }
            else if (k == "spi-s")  { spi_s  = static_cast<uint32_t>(std::stoul(v)); got_ss = true; }
            else if (k == "port-c") { port_c = static_cast<uint16_t>(std::stoul(v)); got_pc = true; }
            else if (k == "port-s") { port_s = static_cast<uint16_t>(std::stoul(v)); got_ps = true; }
            else if (k == "alg")    { alg    = toLower(v); }
            else if (k == "ealg")   { ealg   = toLower(v); }
        } catch (...) {
            return false;
        }
    }
    return (got_sc && got_ss && got_pc && got_ps);
}

bool IpsecModule::mapAlgorithms(const std::string &sip_alg, const std::string &sip_ealg,
                                std::string &xfrm_auth, uint32_t &trunc_bits,
                                std::string &xfrm_crypt) {
    if (sip_alg == "hmac-sha-1-96") {
        xfrm_auth = "hmac(sha1)";
        trunc_bits = 96;
    } else if (sip_alg == "hmac-md5-96") {
        xfrm_auth = "hmac(md5)";
        trunc_bits = 96;
    } else {
        return false;
    }

    if (sip_ealg.empty() || sip_ealg == "null") {
        xfrm_crypt = "ecb(cipher_null)";
    } else if (sip_ealg == "aes-cbc") {
        xfrm_crypt = "cbc(aes)";
    } else if (sip_ealg == "des-ede3-cbc") {
        xfrm_crypt = "cbc(des3_ede)";
    } else {
        return false;
    }
    return true;
}

std::string IpsecModule::buildSecurityClientHeader(const IpsecUserSession &s) {
    std::ostringstream oss;
    oss << "ipsec-3gpp;prot=esp;mod=trans"
        << ";alg=" << s.sec_client_alg
        << ";ealg=" << s.sec_client_ealg
        << ";spi-c=" << s.params.ue_spi_c
        << ";spi-s=" << s.params.ue_spi_s
        << ";port-c=" << s.params.ue_port_c
        << ";port-s=" << s.params.ue_port_s;
    return oss.str();
}

pj_bool_t IpsecModule::onRxResponseCb(pjsip_rx_data *rdata) {
    return instance_ ? instance_->handleRxResponse(rdata) : PJ_FALSE;
}

pj_status_t IpsecModule::onTxRequestCb(pjsip_tx_data *tdata) {
    return instance_ ? instance_->handleTxRequest(tdata) : PJ_SUCCESS;
}

pj_bool_t IpsecModule::handleRxResponse(pjsip_rx_data *rdata) {
    if (rdata->msg_info.msg->line.status.code != 401) {
        return PJ_FALSE;
    }
    if (!rdata->msg_info.cseq ||
        rdata->msg_info.cseq->method.id != PJSIP_REGISTER_METHOD) {
        return PJ_FALSE;
    }

    pj_str_t hdr_name = pj_str(const_cast<char*>("Security-Server"));
    auto *sec_srv = static_cast<pjsip_generic_string_hdr*>(
        pjsip_msg_find_hdr_by_name(rdata->msg_info.msg, &hdr_name, nullptr));
    if (!sec_srv || !sec_srv->hvalue.ptr || sec_srv->hvalue.slen <= 0) {
        return PJ_FALSE;
    }

    std::string sec_srv_val(sec_srv->hvalue.ptr, sec_srv->hvalue.slen);
    std::string user = extractUsername(rdata->msg_info.msg);

    std::lock_guard<std::mutex> lock(mtx_);
    auto it = sessions_.find(user);
    if (it == sessions_.end()) {
        return PJ_FALSE;
    }

    IpsecUserSession &sess = it->second;

    uint32_t srv_spi_c = 0, srv_spi_s = 0;
    uint16_t srv_port_c = 0, srv_port_s = 0;
    std::string alg, ealg;
    if (!parseSecurityServer(sec_srv_val, srv_spi_c, srv_spi_s,
                             srv_port_c, srv_port_s, alg, ealg)) {
        std::cerr << "[IPsec] Failed to parse Security-Server: " << sec_srv_val << std::endl;
        return PJ_FALSE;
    }

    if (!mapAlgorithms(alg, ealg, sess.params.auth_alg,
                       sess.params.auth_trunc_bits, sess.params.crypt_alg)) {
        std::cerr << "[IPsec] Unsupported algorithms: alg=" << alg
                  << " ealg=" << ealg << std::endl;
        return PJ_FALSE;
    }

    if (sess.params.crypt_alg == "ecb(cipher_null)") {
        sess.params.ck.clear();
    }

    // Tear down any previous SA before installing the newly negotiated SA
    if (sess.sa_installed) {
        xfrm_.removeImsSession(sess.params);
        sess.sa_installed = false;
    }

    sess.params.pcscf_spi_c = srv_spi_c;
    sess.params.pcscf_spi_s = srv_spi_s;
    sess.params.pcscf_port_c = srv_port_c;
    sess.params.pcscf_port_s = srv_port_s;
    sess.security_verify_val = sec_srv_val;

    std::string err;
    if (!xfrm_.installImsSession(sess.params, err)) {
        std::cerr << "[IPsec] XFRM install failed for " << user << ": " << err << std::endl;
        return PJ_FALSE;
    }
    sess.sa_installed = true;

    std::cout << "[IPsec] SAs installed for " << user
              << " (" << sess.params.local_ip << ":" << sess.params.ue_port_c
              << " <-> " << sess.params.remote_ip << ":" << sess.params.pcscf_port_s
              << ", alg=" << alg << ", ealg=" << ealg << ")" << std::endl;

    pjsip_tpselector tp_sel;
    pj_bzero(&tp_sel, sizeof(tp_sel));
    bool have_prot_tp = false;

    // 1. Switch regc & account to protected transport (ue_port_c) + route (pcscf_port_s)
    if (sess.acc_id != PJSUA_INVALID_ID && sess.tid_port_c != PJSUA_INVALID_ID) {
        pjsua_acc *acc = &pjsua_var.acc[sess.acc_id];
        pjsip_transport *prot_tp = pjsua_var.tpdata[sess.tid_port_c].data.tp;

        if (prot_tp) {
            acc->cfg.transport_id = sess.tid_port_c;

            // Update account route_set so future INVITEs route to pcscf_port_s
            pj_list_init(&acc->route_set);
            pjsip_route_hdr *acc_route = pjsip_route_hdr_create(acc->pool);
            pjsip_sip_uri *aruri = pjsip_sip_uri_create(acc->pool, PJ_FALSE);
            pj_strdup2(acc->pool, &aruri->host, sess.params.remote_ip.c_str());
            aruri->port = sess.params.pcscf_port_s;
            aruri->lr_param = 1;
            acc_route->name_addr.uri = reinterpret_cast<pjsip_uri*>(aruri);
            pj_list_push_back(&acc->route_set, acc_route);

            tp_sel.type = PJSIP_TPSELECTOR_TRANSPORT;
            tp_sel.u.transport = prot_tp;
            have_prot_tp = true;

            if (acc->regc) {
                pjsip_regc_set_transport(acc->regc, &tp_sel);
                pjsip_regc_set_route_set(acc->regc, &acc->route_set);
            }
        }
    }

    // 2. Patch tsx->last_tx so pjsip_auth_clt_reinit_req clones the protected Route,
    //    Contact (ue_port_s), and transport, and re-resolves destination to pcscf_port_s
    pj_str_t tsx_key;
    pjsip_tsx_create_key(rdata->tp_info.pool, &tsx_key, PJSIP_ROLE_UAC,
                         &rdata->msg_info.cseq->method, rdata);
    pjsip_transaction *tsx = pjsip_tsx_layer_find_tsx(&tsx_key, PJ_TRUE);
    std::cout << "[IPsec] Routing patch: tsx=" << (tsx ? "found" : "NULL")
              << " prot_tp=" << (have_prot_tp ? "OK" : "NULL") << std::endl;

    if (tsx) {
        pjsip_tx_data *old_tx = tsx->last_tx;
        if (old_tx && old_tx->msg) {
            // Replace Route headers with protected P-CSCF port-s
            auto *h = static_cast<pjsip_hdr*>(
                pjsip_msg_find_hdr(old_tx->msg, PJSIP_H_ROUTE, nullptr));
            while (h) {
                auto *next = static_cast<pjsip_hdr*>(
                    pjsip_msg_find_hdr(old_tx->msg, PJSIP_H_ROUTE, h->next));
                pj_list_erase(h);
                h = next;
            }

            pjsip_route_hdr *route = pjsip_route_hdr_create(old_tx->pool);
            pjsip_sip_uri *ruri = pjsip_sip_uri_create(old_tx->pool, PJ_FALSE);
            pj_strdup2(old_tx->pool, &ruri->host, sess.params.remote_ip.c_str());
            ruri->port = sess.params.pcscf_port_s;
            ruri->lr_param = 1;
            route->name_addr.uri = reinterpret_cast<pjsip_uri*>(ruri);
            pjsip_msg_insert_first_hdr(old_tx->msg, reinterpret_cast<pjsip_hdr*>(route));

            // Point Contact to protected UE port-s
            auto *chdr = static_cast<pjsip_contact_hdr*>(
                pjsip_msg_find_hdr(old_tx->msg, PJSIP_H_CONTACT, nullptr));
            if (chdr && chdr->uri) {
                auto *curi = static_cast<pjsip_sip_uri*>(pjsip_uri_get_uri(chdr->uri));
                if (curi && (PJSIP_URI_SCHEME_IS_SIP(curi) || PJSIP_URI_SCHEME_IS_SIPS(curi))) {
                    curi->port = sess.params.ue_port_s;
                }
            }

            // Force re-resolution to Route (<pcscf:port_s;lr>) over protected transport
            pj_bzero(&old_tx->dest_info, sizeof(old_tx->dest_info));
            if (have_prot_tp) {
                pjsip_tx_data_set_transport(old_tx, &tp_sel);
            }
            pjsip_tx_data_invalidate_msg(old_tx);
        }
        pj_grp_lock_release(tsx->grp_lock);
    }

    return PJ_FALSE;
    // Let mod-tsx-layer & pjsip_regc continue and send the authenticated REGISTER
}

pj_status_t IpsecModule::handleTxRequest(pjsip_tx_data *tdata) {
    auto method_id = tdata->msg->line.req.method.id;
    if (method_id != PJSIP_REGISTER_METHOD && method_id != PJSIP_INVITE_METHOD) {
        return PJ_SUCCESS;
    }

    std::string user = extractUsername(tdata->msg);
    std::lock_guard<std::mutex> lock(mtx_);
    auto it = sessions_.find(user);
    if (it == sessions_.end()) {
        return PJ_SUCCESS;
    }

    const IpsecUserSession &sess = it->second;

    if (!hasHeaderValue(tdata->msg, "Require", "sec-agree")) {
        addRequireTag(tdata, "sec-agree");
    }
    if (!hasHeaderValue(tdata->msg, "Proxy-Require", "sec-agree")) {
        addGenericHeader(tdata, "Proxy-Require", "sec-agree");
    }

    if (method_id == PJSIP_REGISTER_METHOD &&
        !hasHeaderValue(tdata->msg, "Security-Client", "ipsec-3gpp")) {
        addGenericHeader(tdata, "Security-Client", buildSecurityClientHeader(sess));
    }

    if (sess.sa_installed && !sess.security_verify_val.empty() &&
        !hasHeaderValue(tdata->msg, "Security-Verify", "ipsec-3gpp")) {
        addGenericHeader(tdata, "Security-Verify", sess.security_verify_val);
    }
    // Ensure Contact URI advertises protected ue_port_s once IPsec SA is active
    if (sess.sa_installed) {
        auto *chdr = static_cast<pjsip_contact_hdr*>(
            pjsip_msg_find_hdr(tdata->msg, PJSIP_H_CONTACT, nullptr));
        if (chdr && chdr->uri) {
            auto *curi = static_cast<pjsip_sip_uri*>(pjsip_uri_get_uri(chdr->uri));
            if (curi && (PJSIP_URI_SCHEME_IS_SIP(curi) || PJSIP_URI_SCHEME_IS_SIPS(curi))) {
                curi->port = sess.params.ue_port_s;
            }
        }
    }
    pjsip_tx_data_invalidate_msg(tdata);
    return PJ_SUCCESS;
}
