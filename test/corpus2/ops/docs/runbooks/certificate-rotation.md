# Runbook: certificate and key rotation

**Owner:** platform-edge · **Escalation:** #edge-oncall · **Last reviewed:** 2026-11-02

This runbook covers what to do when the `CertificateExpiresSoon` or
`LegacyCipherNegotiated` alerts fire, and the quarterly key-rotation review.
It is a description of the process; the actual work is done by cert-manager,
the Terraform modules and the scripts under `scripts/`, each of which has its
own header comment.

## 1. Where our certificates come from

| Service              | Issuer              | Key type (current) | Rotates           |
|----------------------|---------------------|--------------------|-------------------|
| api.example.com      | Let's Encrypt       | ECDSA P-256        | every 60 days     |
| payments (internal)  | internal-ca         | RSA 3072           | every 75 days     |
| contractors VPN      | easy-rsa on gw02    | RSA 2048           | yearly, by hand   |
| lab network          | offline lab root    | ECDSA P-256 leaves | yearly            |

The table is informational. The source of truth is the resource or script
that issues each certificate, not this page.

## 2. When `CertificateExpiresSoon` fires

1. Open the *TLS overview* dashboard and find the instance in the alert.
2. If it is a cert-manager certificate, check the Certificate resource's
   events for failed orders. Nine times out of ten the ACME HTTP-01 challenge
   path was blocked by a WAF rule.
3. If it is the contractors VPN, page the network team; that CA is not
   automated yet.
4. Never "fix" an expiring cert by extending its validity past 397 days —
   browsers will reject it.

## 3. When `LegacyCipherNegotiated` fires

Someone connected with RC4, 3DES or an MD5-based suite. None of our public
endpoints should allow that any more, so this usually means a config drifted
back to an old template. Compare the endpoint's config with `deploy/` and
redeploy. Note the client user agent in the incident ticket.

## 4. Quarterly review checklist

- [ ] No new RSA-2048 keys since the last review (target: RSA-3072+ or ECDSA).
- [ ] No SHA-1 signatures anywhere in served chains.
- [ ] The X25519MLKEM768 hybrid group is still first on the public API edge,
      and the handshake share on the dashboard has not dropped.
- [ ] Ed25519 SSH host keys on every host built this quarter.
- [ ] The kiosk OTA key exception (SEC-77) is still tracked.
- [ ] Remove anyone who left from the break-glass hardware-key list.

## 5. Background reading

- NIST SP 800-131A Rev. 2 — transitions for key lengths and algorithms.
- NIST IR 8547 — the timeline for moving off RSA and elliptic-curve
  public-key cryptography.
- RFC 8996 — deprecating TLS 1.0 and 1.1.
