#include "xfrm_manager.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <linux/netlink.h>
#include <linux/xfrm.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

struct NlMsgBuf {
    alignas(NLMSG_ALIGNTO) uint8_t data[4096]{};
    nlmsghdr *nlh() { return reinterpret_cast<nlmsghdr*>(data); }
};

bool parseIpv4(const std::string &ip, uint32_t &out_be, std::string &err) {
    in_addr addr{};
    if (inet_pton(AF_INET, ip.c_str(), &addr) != 1) {
        err = "Invalid IPv4 address: " + ip;
        return false;
    }
    out_be = addr.s_addr;
    return true;
}

void fillSelector(xfrm_selector &sel,
                  uint32_t src_be, uint16_t sport,
                  uint32_t dst_be, uint16_t dport,
                  uint8_t ip_proto) {
    std::memset(&sel, 0, sizeof(sel));
    sel.family = AF_INET;
    sel.saddr.a4 = src_be;
    sel.daddr.a4 = dst_be;
    sel.prefixlen_s = 32;
    sel.prefixlen_d = 32;
    sel.proto = ip_proto;
    sel.sport = htons(sport);
    sel.sport_mask = 0xFFFF;
    sel.dport = htons(dport);
    sel.dport_mask = 0xFFFF;
}

bool appendAttr(NlMsgBuf &buf, uint16_t type, const void *payload, size_t len,
                std::string &err) {
    nlmsghdr *nlh = buf.nlh();
    size_t offset = NLMSG_ALIGN(nlh->nlmsg_len);
    size_t attr_len = NLA_HDRLEN + len;
    if (offset + NLA_ALIGN(attr_len) > sizeof(buf.data)) {
        err = "Netlink buffer overflow";
        return false;
    }
    auto *nla = reinterpret_cast<nlattr*>(buf.data + offset);
    nla->nla_type = type;
    nla->nla_len = static_cast<uint16_t>(attr_len);
    if (len > 0 && payload) {
        std::memcpy(buf.data + offset + NLA_HDRLEN, payload, len);
    }
    nlh->nlmsg_len = static_cast<uint32_t>(offset + NLA_ALIGN(attr_len));
    return true;
}

} // namespace

XfrmManager::~XfrmManager() {
    close();
}

bool XfrmManager::open(std::string &err) {
    if (fd_ >= 0) return true;

    fd_ = ::socket(AF_NETLINK, SOCK_RAW, NETLINK_XFRM);
    if (fd_ < 0) {
        err = std::string("socket(NETLINK_XFRM) failed: ") + std::strerror(errno);
        return false;
    }

    sockaddr_nl local{};
    local.nl_family = AF_NETLINK;
    local.nl_pid = 0; // Kernel assigns unique port ID
    if (::bind(fd_, reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0) {
        err = std::string("bind(NETLINK_XFRM) failed: ") + std::strerror(errno);
        ::close(fd_);
        fd_ = -1;
        return false;
    }
    return true;
}

void XfrmManager::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

bool XfrmManager::sendAndWaitAck(void *msg, size_t len, std::string &err) {
    if (fd_ < 0) {
        err = "XFRM Netlink socket is not open";
        return false;
    }

    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;

    ssize_t sent = ::sendto(fd_, msg, len, 0,
                            reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel));
    if (sent < 0 || static_cast<size_t>(sent) != len) {
        err = std::string("sendto(NETLINK_XFRM) failed: ") + std::strerror(errno);
        return false;
    }

    NlMsgBuf resp;
    while (true) {
        ssize_t n = ::recv(fd_, resp.data, sizeof(resp.data), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            err = std::string("recv(NETLINK_XFRM) failed: ") + std::strerror(errno);
            return false;
        }
        if (static_cast<size_t>(n) < sizeof(nlmsghdr)) {
            err = "Truncated Netlink response";
            return false;
        }
        nlmsghdr *rh = resp.nlh();
        if (rh->nlmsg_type == NLMSG_ERROR) {
            auto *nlerr = reinterpret_cast<nlmsgerr*>(NLMSG_DATA(rh));
            if (nlerr->error == 0) {
                return true;
            }
            int e = -nlerr->error;
            err = std::string("XFRM kernel rejected request: ") +
                  std::strerror(e) + " (errno=" + std::to_string(e) + ")";
            return false;
        }
    }
}

bool XfrmManager::addSa(const std::string &src_ip, uint16_t sport,
                        const std::string &dst_ip, uint16_t dport,
                        uint8_t ip_proto, uint32_t spi, uint32_t reqid,
                        const std::string &auth_alg, uint32_t auth_trunc_bits,
                        const std::vector<uint8_t> &auth_key,
                        const std::string &crypt_alg,
                        const std::vector<uint8_t> &crypt_key,
                        std::string &err) {
    uint32_t src_be = 0, dst_be = 0;
    if (!parseIpv4(src_ip, src_be, err) || !parseIpv4(dst_ip, dst_be, err)) {
        return false;
    }

    NlMsgBuf req;
    nlmsghdr *nlh = req.nlh();
    nlh->nlmsg_type = XFRM_MSG_NEWSA;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq_++;
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(xfrm_usersa_info));

    auto *sa = reinterpret_cast<xfrm_usersa_info*>(NLMSG_DATA(nlh));
    fillSelector(sa->sel, src_be, sport, dst_be, dport, ip_proto);
    sa->id.daddr.a4 = dst_be;
    sa->id.spi = htonl(spi);
    sa->id.proto = IPPROTO_ESP;
    sa->saddr.a4 = src_be;
    sa->family = AF_INET;
    sa->mode = XFRM_MODE_TRANSPORT;
    sa->replay_window = 32;
    sa->reqid = reqid;
    sa->lft.soft_byte_limit = XFRM_INF;
    sa->lft.hard_byte_limit = XFRM_INF;
    sa->lft.soft_packet_limit = XFRM_INF;
    sa->lft.hard_packet_limit = XFRM_INF;

    // Integrity algorithm (XFRMA_ALG_AUTH_TRUNC)
    {
        std::vector<uint8_t> abuf(sizeof(xfrm_algo_auth) + auth_key.size(), 0);
        auto *alg = reinterpret_cast<xfrm_algo_auth*>(abuf.data());
        std::snprintf(alg->alg_name, sizeof(alg->alg_name), "%s", auth_alg.c_str());
        alg->alg_key_len = static_cast<unsigned int>(auth_key.size() * 8);
        alg->alg_trunc_len = auth_trunc_bits;
        if (!auth_key.empty()) {
            std::memcpy(abuf.data() + sizeof(xfrm_algo_auth), auth_key.data(), auth_key.size());
        }
        if (!appendAttr(req, XFRMA_ALG_AUTH_TRUNC, abuf.data(), abuf.size(), err)) {
            return false;
        }
    }

    // Encryption algorithm (XFRMA_ALG_CRYPT)
    {
        std::vector<uint8_t> cbuf(sizeof(xfrm_algo) + crypt_key.size(), 0);
        auto *alg = reinterpret_cast<xfrm_algo*>(cbuf.data());
        std::snprintf(alg->alg_name, sizeof(alg->alg_name), "%s", crypt_alg.c_str());
        alg->alg_key_len = static_cast<unsigned int>(crypt_key.size() * 8);
        if (!crypt_key.empty()) {
            std::memcpy(cbuf.data() + sizeof(xfrm_algo), crypt_key.data(), crypt_key.size());
        }
        if (!appendAttr(req, XFRMA_ALG_CRYPT, cbuf.data(), cbuf.size(), err)) {
            return false;
        }
    }

    return sendAndWaitAck(req.data, nlh->nlmsg_len, err);
}

bool XfrmManager::delSa(const std::string &src_ip, const std::string &dst_ip,
                        uint32_t spi, std::string &err) {
    uint32_t src_be = 0, dst_be = 0;
    if (!parseIpv4(src_ip, src_be, err) || !parseIpv4(dst_ip, dst_be, err)) {
        return false;
    }

    NlMsgBuf req;
    nlmsghdr *nlh = req.nlh();
    nlh->nlmsg_type = XFRM_MSG_DELSA;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq_++;
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(xfrm_usersa_id));

    auto *sid = reinterpret_cast<xfrm_usersa_id*>(NLMSG_DATA(nlh));
    sid->daddr.a4 = dst_be;
    sid->spi = htonl(spi);
    sid->family = AF_INET;
    sid->proto = IPPROTO_ESP;

    xfrm_address_t saddr{};
    saddr.a4 = src_be;
    if (!appendAttr(req, XFRMA_SRCADDR, &saddr, sizeof(saddr), err)) {
        return false;
    }

    return sendAndWaitAck(req.data, nlh->nlmsg_len, err);
}

bool XfrmManager::addSp(const std::string &src_ip, uint16_t sport,
                        const std::string &dst_ip, uint16_t dport,
                        uint8_t ip_proto, uint32_t spi, uint32_t reqid,
                        uint8_t dir, std::string &err) {
    uint32_t src_be = 0, dst_be = 0;
    if (!parseIpv4(src_ip, src_be, err) || !parseIpv4(dst_ip, dst_be, err)) {
        return false;
    }

    NlMsgBuf req;
    nlmsghdr *nlh = req.nlh();
    nlh->nlmsg_type = XFRM_MSG_NEWPOLICY;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq_++;
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(xfrm_userpolicy_info));

    auto *sp = reinterpret_cast<xfrm_userpolicy_info*>(NLMSG_DATA(nlh));
    fillSelector(sp->sel, src_be, sport, dst_be, dport, ip_proto);
    sp->dir = dir;
    sp->action = XFRM_POLICY_ALLOW;
    sp->priority = 1000;
    sp->lft.soft_byte_limit = XFRM_INF;
    sp->lft.hard_byte_limit = XFRM_INF;
    sp->lft.soft_packet_limit = XFRM_INF;
    sp->lft.hard_packet_limit = XFRM_INF;

    xfrm_user_tmpl tmpl{};
    tmpl.id.proto = IPPROTO_ESP;
    tmpl.id.daddr.a4 = dst_be;
    tmpl.id.spi = htonl(spi);
    tmpl.saddr.a4 = src_be;
    tmpl.family = AF_INET;
    tmpl.mode = XFRM_MODE_TRANSPORT;
    tmpl.reqid = reqid;
    tmpl.aalgos = ~0U;
    tmpl.ealgos = ~0U;
    tmpl.calgos = ~0U;

    if (!appendAttr(req, XFRMA_TMPL, &tmpl, sizeof(tmpl), err)) {
        return false;
    }

    return sendAndWaitAck(req.data, nlh->nlmsg_len, err);
}

bool XfrmManager::delSp(const std::string &src_ip, uint16_t sport,
                        const std::string &dst_ip, uint16_t dport,
                        uint8_t ip_proto, uint8_t dir, std::string &err) {
    uint32_t src_be = 0, dst_be = 0;
    if (!parseIpv4(src_ip, src_be, err) || !parseIpv4(dst_ip, dst_be, err)) {
        return false;
    }

    NlMsgBuf req;
    nlmsghdr *nlh = req.nlh();
    nlh->nlmsg_type = XFRM_MSG_DELPOLICY;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq_++;
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(xfrm_userpolicy_id));

    auto *pid = reinterpret_cast<xfrm_userpolicy_id*>(NLMSG_DATA(nlh));
    fillSelector(pid->sel, src_be, sport, dst_be, dport, ip_proto);
    pid->dir = dir;

    return sendAndWaitAck(req.data, nlh->nlmsg_len, err);
}

bool XfrmManager::installImsSession(const ImsIpsecParams &p, std::string &err) {
    // 1. OUT: UE:port_c -> PCSCF:port_s (SPI = pcscf_spi_s)
    if (!addSa(p.local_ip, p.ue_port_c, p.remote_ip, p.pcscf_port_s,
               p.ip_proto, p.pcscf_spi_s, p.reqid_base + 0,
               p.auth_alg, p.auth_trunc_bits, p.ik, p.crypt_alg, p.ck, err) ||
        !addSp(p.local_ip, p.ue_port_c, p.remote_ip, p.pcscf_port_s,
               p.ip_proto, p.pcscf_spi_s, p.reqid_base + 0, XFRM_POLICY_OUT, err)) {
        removeImsSession(p);
        return false;
    }

    // 2. IN: PCSCF:port_s -> UE:port_c (SPI = ue_spi_c)
    if (!addSa(p.remote_ip, p.pcscf_port_s, p.local_ip, p.ue_port_c,
               p.ip_proto, p.ue_spi_c, p.reqid_base + 1,
               p.auth_alg, p.auth_trunc_bits, p.ik, p.crypt_alg, p.ck, err) ||
        !addSp(p.remote_ip, p.pcscf_port_s, p.local_ip, p.ue_port_c,
               p.ip_proto, p.ue_spi_c, p.reqid_base + 1, XFRM_POLICY_IN, err)) {
        removeImsSession(p);
        return false;
    }

    // 3. IN: PCSCF:port_c -> UE:port_s (SPI = ue_spi_s)
    if (!addSa(p.remote_ip, p.pcscf_port_c, p.local_ip, p.ue_port_s,
               p.ip_proto, p.ue_spi_s, p.reqid_base + 2,
               p.auth_alg, p.auth_trunc_bits, p.ik, p.crypt_alg, p.ck, err) ||
        !addSp(p.remote_ip, p.pcscf_port_c, p.local_ip, p.ue_port_s,
               p.ip_proto, p.ue_spi_s, p.reqid_base + 2, XFRM_POLICY_IN, err)) {
        removeImsSession(p);
        return false;
    }

    // 4. OUT: UE:port_s -> PCSCF:port_c (SPI = pcscf_spi_c)
    if (!addSa(p.local_ip, p.ue_port_s, p.remote_ip, p.pcscf_port_c,
               p.ip_proto, p.pcscf_spi_c, p.reqid_base + 3,
               p.auth_alg, p.auth_trunc_bits, p.ik, p.crypt_alg, p.ck, err) ||
        !addSp(p.local_ip, p.ue_port_s, p.remote_ip, p.pcscf_port_c,
               p.ip_proto, p.pcscf_spi_c, p.reqid_base + 3, XFRM_POLICY_OUT, err)) {
        removeImsSession(p);
        return false;
    }
    if (p.loopback_peer_policies) {
        if (!addSp(p.local_ip, p.ue_port_c, p.remote_ip, p.pcscf_port_s,
                   p.ip_proto, p.pcscf_spi_s, p.reqid_base + 0, XFRM_POLICY_IN, err) ||
            !addSp(p.remote_ip, p.pcscf_port_s, p.local_ip, p.ue_port_c,
                   p.ip_proto, p.ue_spi_c, p.reqid_base + 1, XFRM_POLICY_OUT, err)) {
            removeImsSession(p);
            return false;
        }
    }
    return true;
}

void XfrmManager::removeImsSession(const ImsIpsecParams &p) {
    std::string ignored;
    delSp(p.local_ip,  p.ue_port_c,    p.remote_ip, p.pcscf_port_s, p.ip_proto, XFRM_POLICY_OUT, ignored);
    delSp(p.remote_ip, p.pcscf_port_s, p.local_ip,  p.ue_port_c,    p.ip_proto, XFRM_POLICY_IN,  ignored);
    delSp(p.remote_ip, p.pcscf_port_c, p.local_ip,  p.ue_port_s,    p.ip_proto, XFRM_POLICY_IN,  ignored);
    delSp(p.local_ip,  p.ue_port_s,    p.remote_ip, p.pcscf_port_c, p.ip_proto, XFRM_POLICY_OUT, ignored);

    delSa(p.local_ip,  p.remote_ip, p.pcscf_spi_s, ignored);
    delSa(p.remote_ip, p.local_ip,  p.ue_spi_c,    ignored);
    delSa(p.remote_ip, p.local_ip,  p.ue_spi_s,    ignored);
    delSa(p.local_ip,  p.remote_ip, p.pcscf_spi_c, ignored);
    if (p.loopback_peer_policies) {
        delSp(p.local_ip,  p.ue_port_c,    p.remote_ip, p.pcscf_port_s, p.ip_proto, XFRM_POLICY_IN,  ignored);
        delSp(p.remote_ip, p.pcscf_port_s, p.local_ip,  p.ue_port_c,    p.ip_proto, XFRM_POLICY_OUT, ignored);
    }
}
