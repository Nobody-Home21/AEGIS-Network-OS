#include "new/src/ssl/TlsIdentity.h"
#include <cassert>
#include <iostream>
int main() {
 using K=Ssl::TlsIdentityKind;
 struct Case {const char *in;K kind;const char *out;};
 const Case cases[]={
  {"192.0.2.44",K::Ip,"192.0.2.44"},{"2001:db8::44",K::Ip,"2001:db8::44"},
  {"[2001:db8::44]",K::Ip,"2001:db8::44"},{"[::1]",K::Ip,"::1"},
  {"[::ffff:192.0.2.44]",K::Ip,"::ffff:192.0.2.44"},
  {"127.1",K::Ip,"127.1"},{"2130706433",K::Ip,"2130706433"},{"0x7f000001",K::Ip,"0x7f000001"},
  {"valid.example",K::Dns,"valid.example"},{"one.wild.example",K::Dns,"one.wild.example"},
  {"EXAMPLE.COM.",K::Dns,"EXAMPLE.COM."},{"xn--bcher-kva.example",K::Dns,"xn--bcher-kva.example"},
  {nullptr,K::Invalid,""},{"",K::Invalid,""},{"[]",K::Invalid,""},
  {"[::1",K::Invalid,""},{"::1]",K::Invalid,""},{"[[::1]]",K::Invalid,""},
  {"[::1]x",K::Invalid,""},{"[::1]x]",K::Invalid,""},{"[::1]:443",K::Invalid,""},
  {"[127.0.0.1]",K::Invalid,""},{"[valid.example]",K::Invalid,""},
  {"[fe80::1%lo]",K::Invalid,""},{"foo[bar]",K::Invalid,""},{"2001:db8::oops",K::Invalid,""},
  {"bad name",K::Invalid,""},{"bad\nname",K::Invalid,""}};
 for(const auto &v:cases){auto r=Ssl::NormalizeTlsIdentity(v.in);assert(r.kind==v.kind);assert(r.name==v.out);}
 const std::string tooLong(256,'a');assert(Ssl::NormalizeTlsIdentity(tooLong.c_str()).kind==K::Invalid);
 std::cout<<"PASS 29 exact production-header identity cases\n";
}
