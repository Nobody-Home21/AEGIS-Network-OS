#include <netdb.h>
#include <cassert>
#include <iostream>
#include HEADER
static bool inject=false;
static int injectedResult=0;
extern "C" int __real_getaddrinfo(const char *,const char *,const struct addrinfo *,struct addrinfo **);
extern "C" int __wrap_getaddrinfo(const char *host,const char *service,const struct addrinfo *hints,struct addrinfo **result) {
 if(inject){*result=nullptr;return injectedResult;}
 return __real_getaddrinfo(host,service,hints,result);
}
int main() {
 using K=Ssl::TlsIdentityKind;
 unsigned cases=0;
 assert(Ssl::NormalizeTlsIdentity("192.0.2.44").kind==K::Ip);++cases;
 assert(Ssl::NormalizeTlsIdentity("valid.example").kind==K::Dns);++cases;
 inject=true;
 const int errors[]={EAI_MEMORY,EAI_SYSTEM,EAI_AGAIN,EAI_FAIL};
 for(const auto error:errors){injectedResult=error;auto identity=Ssl::NormalizeTlsIdentity("192.0.2.44");
#ifdef FIXED
 assert(identity.kind==K::Invalid);
#else
 assert(identity.kind==K::Dns);
#endif
 ++cases;}
 injectedResult=0;
#ifdef FIXED
 assert(Ssl::NormalizeTlsIdentity("192.0.2.44").kind==K::Invalid);
#else
 assert(Ssl::NormalizeTlsIdentity("192.0.2.44").kind==K::Ip);
#endif
 ++cases;
 injectedResult=EAI_NONAME;assert(Ssl::NormalizeTlsIdentity("valid.example").kind==K::Dns);++cases;
 std::cout<<"PASS "<<cases<<" bounded exact-header parser fault/control cases\n";
}
