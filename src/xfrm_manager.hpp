#pragma once

#include <cstdint>
#include <string>
#include <vector>

struct ImsIpsecParams {
    std::string local_ip;   // UE IPv4
    std::string remote_ip;  // P-CSCF IPv4

    uint16_t ue_port_c = 0;
    uint16_t ue_port_s = 0;
    uint16_t pcscf_port_c = 0;
    uint16_t pcscf_port_s = 0;

    uint32_t ue_spi_c = 0;
    uint32_t ue_spi_s = 0;
    uint32_t pcscf_spi_c = 0;
    uint32_t pcscf_spi_s = 0;

    uint8_t ip_proto = 17;  // IPPROTO_UDP (17) or IPPROTO_TCP (6)

    // Integrity (e.g., "hmac(sha1)" with 96-bit trunc, 20-byte key)
    std::string auth_alg = "hmac(sha1)";
    uint32_t auth_trunc_bits = 96;
    std::vector<uint8_t> ik;

    // Encryption (e.g., "ecb(cipher_null)" with empty key, or "cbc(aes)" with 16-byte key)
    std::string crypt_alg = "ecb(cipher_null)";
    std::vector<uint8_t> ck;

    uint32_t reqid_base = 100;
    bool loopback_peer_policies = false;
};

class XfrmManager {
public:
    XfrmManager() = default;
    ~XfrmManager();

    XfrmManager(const XfrmManager&) = delete;
    XfrmManager& operator=(const XfrmManager&) = delete;

    bool open(std::string &err);
    void close();

    // Low-level primitives
    bool addSa(const std::string &src_ip, uint16_t sport,
               const std::string &dst_ip, uint16_t dport,
               uint8_t ip_proto, uint32_t spi, uint32_t reqid,
               const std::string &auth_alg, uint32_t auth_trunc_bits,
               const std::vector<uint8_t> &auth_key,
               const std::string &crypt_alg,
               const std::vector<uint8_t> &crypt_key,
               std::string &err);

    bool delSa(const std::string &src_ip, const std::string &dst_ip,
               uint32_t spi, std::string &err);

    bool addSp(const std::string &src_ip, uint16_t sport,
               const std::string &dst_ip, uint16_t dport,
               uint8_t ip_proto, uint32_t spi, uint32_t reqid,
               uint8_t dir, std::string &err);

    bool delSp(const std::string &src_ip, uint16_t sport,
               const std::string &dst_ip, uint16_t dport,
               uint8_t ip_proto, uint8_t dir, std::string &err);

    // High-level 3GPP IMS 4-SA + 4-SP lifecycle
    bool installImsSession(const ImsIpsecParams &p, std::string &err);
    void removeImsSession(const ImsIpsecParams &p);

private:
    int fd_ = -1;
    uint32_t seq_ = 1;

    bool sendAndWaitAck(void *msg, size_t len, std::string &err);
};
