# Offline pcap reading (I4)

`scan` reads packet captures it finds in the tree (`.pcap`, `.pcapng`, `.cap`) and reports the key exchange each recorded TLS and SSH handshake negotiated. It is **offline only**: it parses the file and connects to nothing. Live probing is a separate, opt-in command (I1).

## What is read

- File formats: classic pcap (both byte orders, microsecond and nanosecond timestamps) and pcapng (section header, interface description, enhanced and simple packet blocks).
- Link types: Ethernet (with 802.1Q VLAN tags), raw IP, Linux cooked capture v1 and v2, BSD loopback. IPv4 and IPv6, TCP only (QUIC is not read).
- TCP: each direction is reassembled in sequence order up to the first gap, so reordered segments and retransmissions are handled and a lost segment ends that flow's analysis. The client side is the SYN sender, else the side that sent a ClientHello, else the side with the higher port.
- TLS: ClientHello (SNI, supported_groups, key_share) and ServerHello (supported_versions, key_share; HelloRetryRequest is followed to the second ServerHello). For TLS 1.2 and lower the curve comes from ServerKeyExchange when present.
- SSH: the identification banner and both KEXINIT packets. The negotiated key exchange is the first client algorithm the server also lists (RFC 4253 section 7.1).

## Rules

| Rule | Severity | Triggers on |
| --- | --- | --- |
| `pcap-tls-classical-key-exchange` | high | A captured TLS handshake whose server reply selected a classical group (X25519, P-256, ...) or TLS 1.2 or lower. The message names the client and server addresses, the SNI and whether the client offered an ML-KEM hybrid, which tells you which side to fix |
| `pcap-ssh-classical-key-exchange` | high | A captured SSH handshake whose negotiated key exchange is not `mlkem768x25519-sha256` or `sntrup761x25519-sha512` |

Handshakes that negotiate an ML-KEM hybrid (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) or a post-quantum SSH key exchange get a `pq-on` rating instead of a finding (see [ratings](ratings.md)).

Findings point at the capture file with line 0, since a capture has no lines; the location is in the message (`pcap tls 10.0.0.1:51000 -> 10.0.0.2:443 (SNI example.com)`).

## Decisions

- Handshakes with no captured server reply (TLS) or with no common SSH key exchange are skipped: nothing was negotiated.
- Limits: captures above 64 MiB are skipped (reported as too large), and reading stops after 2,000,000 packets, 8,192 flows or 256 KiB per flow direction.
- Pcap fixtures are generated inside the Go tests from real `crypto/tls` handshakes on 127.0.0.1, not committed: a binary file cannot carry the `# FLAG:` labels the precision test uses.
- Encrypted Client Hello hides the inner SNI; the outer SNI is reported.

Sources: [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446), [IANA TLS supported groups](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8), [draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/), [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253#section-7.1), [pcapng](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-02.html), NIST IR 8547.
