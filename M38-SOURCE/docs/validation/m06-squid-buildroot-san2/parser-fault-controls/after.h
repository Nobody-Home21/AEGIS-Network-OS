/*
 * AEGIS local TLS identity boundary helper.
 * Distributed with the patched Squid source under GPLv2+; see COPYING.
 */
#ifndef SQUID_SRC_SSL_TLSIDENTITY_H
#define SQUID_SRC_SSL_TLSIDENTITY_H

#include <arpa/inet.h>
#include <netdb.h>
#include <cstring>
#include <string>

namespace Ssl {
enum class TlsIdentityKind { Invalid, Dns, Ip };
struct TlsIdentity {
    TlsIdentityKind kind = TlsIdentityKind::Invalid;
    std::string name;
};

/// Normalize only TLS connection identities, never certificate CN/SAN contents.
/// Input is bounded by Squid's URI host storage; numeric classification does no DNS.
inline TlsIdentity NormalizeTlsIdentity(const char *input)
{
    TlsIdentity result;
    if (!input)
        return result;
    const auto length = strnlen(input, 256);
    if (!length || length == 256)
        return result;
    for (size_t i = 0; i < length; ++i) {
        const auto c = static_cast<unsigned char>(input[i]);
        if (c <= 0x20 || c == 0x7f)
            return result;
    }
    if (input[0] == '[') {
        // Unlike Ip::Address::fromHost(), require a closing bracket and no suffix.
        // INET6_ADDRSTRLEN includes NUL; two URI brackets need one extra byte.
        if (length < 4 || length > INET6_ADDRSTRLEN + 1 || input[length - 1] != ']')
            return result;
        const std::string literal(input + 1, length - 2);
        struct in6_addr address;
        if (inet_pton(AF_INET6, literal.c_str(), &address) != 1)
            return result; // also rejects DNS, IPv4, scoped or nested brackets
        result.kind = TlsIdentityKind::Ip;
        result.name = literal;
        return result;
    }
    if (std::strchr(input, '[') || std::strchr(input, ']'))
        return result;

    // Preserve SAN1's numeric classification, including legacy numeric spellings.
    // X509_check_ip_asc will reject nonstandard spellings instead of using DNS/CN.
    struct addrinfo hints = {};
    hints.ai_flags = AI_NUMERICHOST;
    struct addrinfo *addresses = nullptr;
    const auto rc = getaddrinfo(input, nullptr, &hints, &addresses);
    const bool numeric = rc == 0 && addresses;
    if (addresses)
        freeaddrinfo(addresses);
    if ((rc == 0 && !numeric) || (rc != 0 && rc != EAI_NONAME))
        return result; // resource/system failures must not downgrade an IP to DNS
    if (!numeric && std::strchr(input, ':'))
        return result; // malformed raw IPv6 must not become DNS or SNI
    result.kind = numeric ? TlsIdentityKind::Ip : TlsIdentityKind::Dns;
    result.name.assign(input, length);
    return result;
}
} // namespace Ssl
#endif
