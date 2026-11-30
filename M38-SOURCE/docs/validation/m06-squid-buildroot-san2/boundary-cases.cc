#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include "san2/src/ssl/TlsIdentity.h"
class SBuf {std::string value;public:explicit SBuf(const std::string &v):value(v){} size_t length()const{return value.size();}const char *c_str()const{return value.c_str();}};
namespace Security {static const char *ErrorString(unsigned long){return "diagnostic-only error text";}}
#define debugs(section,level,message) do {std::ostringstream diagnostic;diagnostic<<message;} while(0)
namespace Ssl {void setClientSNI(SSL *,const char *);}
/// Check the TLS connection identity without reinterpreting certificate names.
static bool
checkTlsServerIdentity(X509 &cert, const SBuf &server)
{
    // Preserve SBuf length: an embedded NUL must not select a truncated identity.
    if (server.length() != strnlen(server.c_str(), 256))
        return false;
    const auto identity = Ssl::NormalizeTlsIdentity(server.c_str());
    if (identity.kind == Ssl::TlsIdentityKind::Invalid)
        return false;
    if (identity.kind == Ssl::TlsIdentityKind::Ip)
        return X509_check_ip_asc(&cert, identity.name.c_str(), 0) == 1;
    return X509_check_host(&cert, identity.name.c_str(), identity.name.size(),
                          X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, nullptr) == 1;
}


void
Ssl::setClientSNI(SSL *ssl, const char *fqdn)
{
    const auto identity = Ssl::NormalizeTlsIdentity(fqdn);
    if (identity.kind != Ssl::TlsIdentityKind::Dns)
        return; // IP literals (including URI-bracketed IPv6) are never SNI.

    //The SSL_CTRL_SET_TLSEXT_HOSTNAME is a openssl macro which indicates
    // if the TLS servername extension (SNI) is enabled in openssl library.
#if defined(SSL_CTRL_SET_TLSEXT_HOSTNAME)
    if (!SSL_set_tlsext_host_name(ssl, identity.name.c_str())) {
        const auto ssl_error = ERR_get_error();
        debugs(83, 3,  "WARNING: unable to set TLS servername extension (SNI): " <<
               Security::ErrorString(ssl_error) << "\n");
    }
#else
    debugs(83, 7,  "no support for TLS servername extension (SNI)");
#endif
}


static unsigned cases=0;
static void expect(bool result,const char *name){if(!result)throw std::runtime_error(name);++cases;}
static X509 *certificate(const char *cn,const char *san){
 auto c=X509_new();if(!c)throw std::runtime_error("X509_new");
 auto name=X509_get_subject_name(c);
 if(X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,reinterpret_cast<const unsigned char *>(cn),-1,-1,0)!=1)throw std::runtime_error("CN");
 if(san){auto ext=X509V3_EXT_conf_nid(nullptr,nullptr,NID_subject_alt_name,const_cast<char *>(san));if(!ext||X509_add_ext(c,ext,-1)!=1)throw std::runtime_error("SAN");X509_EXTENSION_free(ext);}
 return c;
}
int main(){
 auto ip4=certificate("wrong.example","IP:192.0.2.44");
 expect(checkTlsServerIdentity(*ip4,SBuf("192.0.2.44")),"IPv4 iPAddress SAN");
 expect(!checkTlsServerIdentity(*ip4,SBuf("192.0.2.45")),"IPv4 mismatch");
 auto dns_ip=certificate("192.0.2.44","DNS:192.0.2.44");
 expect(!checkTlsServerIdentity(*dns_ip,SBuf("192.0.2.44")),"numeric DNS SAN not IP SAN");
 auto cn_ip=certificate("192.0.2.44",nullptr);
 expect(!checkTlsServerIdentity(*cn_ip,SBuf("192.0.2.44")),"numeric CN not IP SAN");
 auto ip6=certificate("wrong.example","IP:2001:db8::44");
 expect(checkTlsServerIdentity(*ip6,SBuf("2001:db8::44")),"raw IPv6 SAN");
 expect(checkTlsServerIdentity(*ip6,SBuf("[2001:db8::44]")),"URI bracketed IPv6 SAN");
 expect(!checkTlsServerIdentity(*ip6,SBuf("[2001:db8::45]")),"IPv6 mismatch");
 auto mapped=certificate("wrong.example","IP:::ffff:192.0.2.44");
 expect(checkTlsServerIdentity(*mapped,SBuf("[::ffff:192.0.2.44]")),"mapped IPv6 preserved");
 expect(!checkTlsServerIdentity(*ip4,SBuf("[::ffff:192.0.2.44]")),"mapped IPv6 not collapsed into IPv4 SAN");
 auto dns=certificate("allowed.example","DNS:other.example");
 expect(!checkTlsServerIdentity(*dns,SBuf("allowed.example")),"DNS SAN precedes CN");
 expect(checkTlsServerIdentity(*dns,SBuf("other.example")),"DNS SAN valid");
 auto cn=certificate("allowed.example",nullptr);
 expect(checkTlsServerIdentity(*cn,SBuf("allowed.example")),"ordinary DNS CN fallback");
 const std::string binary("allowed.example\0.attacker",24);
 expect(!checkTlsServerIdentity(*cn,SBuf(binary)),"embedded NUL rejected before C string truncation");
 auto wildcard=certificate("wrong.example","DNS:*.wild.example");
 expect(checkTlsServerIdentity(*wildcard,SBuf("one.wild.example")),"one label wildcard");
 expect(!checkTlsServerIdentity(*wildcard,SBuf("wild.example")),"wildcard not apex");
 expect(!checkTlsServerIdentity(*wildcard,SBuf("two.one.wild.example")),"wildcard not multiple labels");
 auto partial=certificate("wrong.example","DNS:w*.wild.example");
 expect(!checkTlsServerIdentity(*partial,SBuf("www.wild.example")),"partial wildcard rejected");
 const char *bad[]={"[2001:db8::44","2001:db8::44]","[2001:db8::44]suffix","[[2001:db8::44]]","[192.0.2.44]","[other.example]","[fe80::1%lo]","2001:db8::oops"};
 for(const auto input:bad)expect(!checkTlsServerIdentity(*cn,SBuf(input)),"malformed identity rejected");
 expect(!checkTlsServerIdentity(*cn,SBuf(std::string(256,'a'))),"bounded connection identity");
 auto ctx=SSL_CTX_new(TLS_client_method());if(!ctx)throw std::runtime_error("TLS context");
 const char *numeric[]={"192.0.2.44","2001:db8::44","[2001:db8::44]","[::ffff:192.0.2.44]","0.0.0.0","::","127.1"};
 for(const auto input:numeric){auto ssl=SSL_new(ctx);Ssl::setClientSNI(ssl,input);expect(!SSL_get_servername(ssl,TLSEXT_NAMETYPE_host_name),"numeric SNI omitted");SSL_free(ssl);}
 for(const auto input:bad){auto ssl=SSL_new(ctx);Ssl::setClientSNI(ssl,input);expect(!SSL_get_servername(ssl,TLSEXT_NAMETYPE_host_name),"malformed SNI omitted");SSL_free(ssl);}
 auto ssl=SSL_new(ctx);Ssl::setClientSNI(ssl,"allowed.example");const auto name=SSL_get_servername(ssl,TLSEXT_NAMETYPE_host_name);expect(name&&std::string(name)=="allowed.example","DNS SNI preserved");SSL_free(ssl);SSL_CTX_free(ctx);
 for(auto c:{ip4,dns_ip,cn_ip,ip6,mapped,dns,cn,wildcard,partial})X509_free(c);
 std::cout<<"PASS "<<cases<<" extracted exact7.6 identity/SNI boundary cases; no handshake or complete Squid build\n";
}
