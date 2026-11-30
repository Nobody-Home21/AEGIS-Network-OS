-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA512

Format: 3.0 (quilt)
Source: dnsmasq
Binary: dnsmasq, dnsmasq-base, dnsmasq-base-lua, dnsmasq-utils
Architecture: any all
Version: 2.91-1+deb13u2
Maintainer: Simon Kelley <simon@thekelleys.org.uk>
Uploaders: Sven Geuer <sge@debian.org>
Homepage: https://www.thekelleys.org.uk/dnsmasq/doc.html
Standards-Version: 4.7.2
Vcs-Browser: https://thekelleys.org.uk/gitweb/?p=dnsmasq-debian.git
Vcs-Git: https://thekelleys.org.uk/git/dnsmasq-debian.git
Testsuite: autopkgtest
Testsuite-Triggers: bind9, bind9-dnsutils, ifupdown, postfix, resolvconf
Build-Depends: dh-exec, gettext, libnetfilter-conntrack-dev [linux-any], libidn2-dev, libdbus-1-dev (>= 0.61), libgmp-dev, nettle-dev (>= 2.4-3), libbsd-dev [kfreebsd-any], liblua5.4-dev, dh-runit, debhelper-compat (= 13), pkgconf, libnftables-dev
Package-List:
 dnsmasq deb net optional arch=all
 dnsmasq-base deb net optional arch=any
 dnsmasq-base-lua deb net optional arch=any
 dnsmasq-utils deb net optional arch=linux-any
Checksums-Sha1:
 f4860fd0218487a552427db55858efae5048bd61 850169 dnsmasq_2.91.orig.tar.gz
 20787b4348cf95590672324079d65f6217871088 38296 dnsmasq_2.91-1+deb13u2.debian.tar.xz
Checksums-Sha256:
 2d26a048df452b3cfa7ba05efbbcdb19b12fe7a0388761eb5d00938624bd76c8 850169 dnsmasq_2.91.orig.tar.gz
 0d227eda115b44df11a36088d5506fdec5c9cf627b0ab8ddfebca40d5a9c880f 38296 dnsmasq_2.91-1+deb13u2.debian.tar.xz
Files:
 66e227a971ec29299f18274251440571 850169 dnsmasq_2.91.orig.tar.gz
 05c6b8d8187e179b4e6df1aac2cd106e 38296 dnsmasq_2.91-1+deb13u2.debian.tar.xz

-----BEGIN PGP SIGNATURE-----

iQJDBAEBCgAtFiEEPfXoqkP8n9/QhvGVrfUO2vit1YUFAmqa8oEPHHNnZUBkZWJp
YW4ub3JnAAoJEK31Dtr4rdWF3foP/2T45W2PlyTeRQPXwhMA/3AJJlQwa4RdYPyF
DFyYMy5lCvT+zoc6DLGLnmZ6ajn6O7zhdLn6EEnAzD++R95d71XtHEehpWODqbIC
gAVrA/E84doN7/SzFc+Tfqi80+myK7gf76OsQ1psCj18tlB31OLZmUeMjAgDJDru
caKe8QYfsS5mRzW5NQjYeOOla3GnddCooFPAQ2iCnVnHMAHSJA0MnkPCP3Uk9umg
XcpVLfCcU6Zp927YecdsKJUdYKbte+Jdn1no8vMFZfxlVhDWFPrK8ZOuVTUGrhn8
0t0EIooR6SaRWGJmRvUU+qJY/N9mOHFhfEtQ9mhliB1aV84c+MSeK247xaA6LddI
CJflEoqPogzyooawho/3rova50xFmbSXyRm9VzYH61J2tYZQhlzwgOx2QvP7HjoQ
xS8qP0181r+XZFgZn+l8dRXeDRBNlVDgNRXZ4efSwfPzhYiHvPzMDr2Dh9gBpVgd
szm1HJbW5P+agtwMAyNwHjMM5JwP/Z9B7DHzGCCGil3FDeCTmYkkUHmJXTQwURIt
hEiNt+P3YAcq1EcaglXKd9EsAQN39/X/l2A2bOfV847Ey8CqTAdX5wMB91seDlVp
nCFd1k0AhiicXn0P4Xwp2kJQMtB7g648Lqpv6oA2PI2Fxnb6bDfUtGZZJcbyPLaB
bPwCxbiF
=pKf8
-----END PGP SIGNATURE-----
