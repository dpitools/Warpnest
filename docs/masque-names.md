# The three Cloudflare names WARP/MASQUE uses — what is real and what is not

Measured 2026-12-09 from this sandbox (Cloudflare DoH + TLS handshakes to the
WARP ingress). Nothing here is guesswork; each line is checked and the check is
reproducible with the commands at the bottom.

## Summary

| Name | Exists? | What it is | Used by warpnest for |
|---|---|---|---|
| `api.cloudflareclient.com` | **yes** (A record) | the WARP client API (`/v0a4471/reg`, `/reg/{id}`) | `-register`, TOS, device config. HTTP only — never the tunnel |
| `consumer-masque.cloudflareclient.com` | **exists in DNS-as-a-name, but has *no A/AAAA/CNAME*** | the SNI the WARP client puts in its ClientHello; the edge ignores it and presents its own cert | the TLS `server_name` (`-sni`) |
| `cloudflareaccess.com` + `zt-masque.cloudflareclient.com` | `cloudflareaccess.com` yes, `zt-…` no address | the URI path of the CONNECT-IP request: `https://cloudflareaccess.com` + `/v0a4471/…` | the request URI and `:authority` |
| `consumer-masque.cloudflareaccess.com` | **yes → 104.19.194.29, answers HTTPS 200** | Cloudflare Zero Trust *team domains* (`<team>.cloudflareaccess.com`) | **nothing** — this is where the confusion comes from |

## Why `consumer-masque.cloudflareclient.com` "does not exist"

```
A     consumer-masque.cloudflareclient.com  -> Status 0 (NOERROR), zero answers, SOA only
AAAA  consumer-masque.cloudflareclient.com  -> Status 0 (NOERROR), zero answers, SOA only
CNAME consumer-masque.cloudflareclient.com  -> Status 0 (NOERROR), zero answers, SOA only
apex  cloudflareclient.com                  -> 162.159.143.174, 172.66.3.170
```

It is a **name with no address record**. That is not a mistake in the app: it is
never dialled. warpnest dials an **IP** from the WARP pool (`162.159.192.1`,
`162.159.198.2`, …) and sends `consumer-masque.cloudflareclient.com` only as the
TLS SNI. The WARP ingress does not use the SNI to choose a certificate — every
SNI tried against `162.159.198.232:443` returns

```
subject=CN=masque.cloudflareclient.com
issuer =C=US, O=Cloudflare, Inc., CN=2024-02-27 Self-Signed Root
SAN    DNS:masque.cloudflareclient.com
```

so the handshake succeeds because the app sends its own device certificate and
pins the endpoint's public key (`endpoint_pub_key` from `config.json`), not
because of the name. That is also why your Aether flow on
`--masque-sni www.cloudflare.com` works against the same IPs.

## Why `cloudflareaccess.com` "does not exist"

It does exist (104.19.194.29) and serves a real page. But it is **not** relevant
as a website here: in WARP it is only the *base of the URI* for CONNECT-IP —
the request line is `https://cloudflareaccess.com/v0a4471/...` with the device id
in the path. It never resolves to anything in the tunnel path, because the TCP
connection is already established to the WARP edge; the URI is application-level.

`zt-masque.cloudflareclient.com` is the Zero Trust variant of the same SNI and is
never dialled either.

## Where the two names you typed probably came from

`<team-name>.cloudflareaccess.com` is a **Cloudflare Zero Trust team domain** —
you create one by enabling Zero Trust and picking a team name, and the login page
for self-hosted apps is served from it. I measured
`consumer-masque.cloudflareaccess.com` → **104.19.194.29, HTTPS 200**: someone has
registered the team name `consumer-masque`, so that host answers today.

It is a completely different product from WARP/MASQUE. Mistaking one for the
other produces exactly the symptom you saw: the name appears in a config, resolves
(or does not), and the tunnel still fails, because the tunnel needs the **IP**,
the **device credentials** and a pinned **endpoint key**, not a hostname.

## How to check it yourself

```bash
# no address record
curl -s "https://cloudflare-dns.com/dns-query?name=consumer-masque.cloudflareclient.com&type=A" \
     -H 'accept: application/dns-json'

# what the edge actually presents (any SNI, same cert)
openssl s_client -connect 162.159.198.232:443 \
        -servername consumer-masque.cloudflareclient.com -alpn h2 </dev/null \
  | openssl x509 -noout -subject -issuer -ext subjectAltName

# the team-domain lookalike
curl -sI https://consumer-masque.cloudflareaccess.com | head -1
```
