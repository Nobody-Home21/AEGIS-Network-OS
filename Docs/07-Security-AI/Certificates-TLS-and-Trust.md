# TLS certificates, trusted roots and management HTTPS

## Separate certificate purposes

AEGIS uses different trust material for HTTPS management, optional proxy/TLS inspection, remote AI-provider TLS, NTS/time sources, signed updates and possibly SSH host identity. **Do not reuse one private key for every role**. Import only the trust anchors necessary for a given service.

### Management HTTPS

The Web UI exposes the active HTTPS endpoint and management bindings under **System > Web access**. The source runtime can load a certificate/key pair for `aegis web --tls-cert ... --tls-key ...`. The appliance may generate a self-signed fallback during initial setup. For production, use a trusted certificate with the intended DNS/IP SAN, keep the private key in protected storage and verify the browser chain.

```sh
# Engineering/lab example (not a production secret path):
aegis web --listen 127.0.0.1:8443 \
  --tls-cert /secure/aegis-server.crt --tls-key /secure/aegis-server.key
```

Do not manually start this second web listener on a running appliance. Use the managed installer and frontend configuration.

### AI provider trust

The provider's `ca_certificate` is optional and only accepts validated trust material through the approved path. It is not an arbitrary URL or a place to paste a private key. The provider connection-test step checks TLS and endpoint reachability; success for one provider request is not a general trust audit.

### Proxy interception CA

Under **Firewall > Web protection**, create or import the dedicated UTM CA for authorized interception. Set the **default CA validity preference** separately from actual CA rotation. A changed preference does not automatically replace an installed CA. Use explicit splice domains where inspection is incompatible or not approved.

### Remote logs / NTS

`AdvancedConfig.logging` and `.time` accept explicit public CA certificate material for TLS remote logging and NTS sources. Unknown, self-signed or expired upstream certificates should fail closed unless a legitimate enterprise trust root has been configured.

## Verification commands

```sh
openssl x509 -in /secure/aegis-server.crt -noout -dates -issuer -subject
openssl x509 -in /secure/aegis-server.crt -noout -ext subjectAltName
openssl s_client -connect 192.168.50.1:8443 -servername aegis.example.internal \
  -CAfile /secure/aegis-root-ca.pem </dev/null
```

Replace host/SNI values with actual certificate identity. Validate rotation in a disposable VM and preserve known-good local console access. Never disable certificate checks merely to make provider discovery or HTTPS management work.

---

**UX7 implementation references:** `src/frontend.rs`, `src/server.rs`, `src/utm.rs`, `src/ai.rs`, `src/advanced.rs`.
