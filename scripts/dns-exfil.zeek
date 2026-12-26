##! Passive DNS exfiltration, tunneling, subdomain cardinality spike,
##! and unauthorized DNS-over-HTTPS (DoH) detection.

@load base/protocols/dns
@load base/protocols/ssl
@load base/protocols/http
@load ./main

module RemMap;

export {
    ## Minimum leftmost DNS label length before Shannon entropy is evaluated.
    const dns_entropy_min_label_len: count = 45 &redef;

    ## Minimum Shannon entropy (bits/char) to raise DNS_High_Entropy_Label.
    const dns_entropy_threshold: double = 3.8 &redef;

    ## TXT/NULL queries per (orig_h, base_domain) within 5 minutes before raising DNS_TXT_Tunnel_Burst.
    const dns_txt_burst_threshold: count = 20 &redef;

    ## Unique subdomains per (orig_h, base_domain) within 5 minutes before raising DNS_Subdomain_Cardinality_Spike.
    const dns_cardinality_threshold: count = 30 &redef;

    ## Benign DNS domain suffixes excluded from entropy & cardinality checks.
    const dns_benign_suffixes: set[string] = {
        ".in-addr.arpa",
        ".ip6.arpa",
        ".cloudfront.net",
        ".akadns.net",
        ".akamaiedge.net",
        ".amazonaws.com",
    } &redef;

    ## Known public DNS-over-HTTPS (DoH) resolver hostnames.
    const known_doh_resolvers: set[string] = {
        "dns.google",
        "dns.google.com",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "dns.quad9.net",
        "doh.opendns.com",
        "dns.nextdns.io",
        "dns.adguard-dns.com",
    } &redef;

    ## Approved DoH resolver hostnames (suppresses DNS_Unauthorized_DoH).
    const allowed_doh_resolvers: set[string] = {} &redef;

    ## Approved source subnets permitted to use DoH.
    const allowed_doh_sources: set[subnet] = {} &redef;

    ## Enable unauthorized DoH detection.
    const enable_doh_detection: bool = T &redef;
}

global dns_txt_counts: table[addr, string] of count &default=0 &create_expire=5min;
global dns_txt_alerted: set[addr, string] &create_expire=5min;

global dns_unique_subs: table[addr, string] of set[string] &create_expire=5min;
global dns_card_alerted: set[addr, string] &create_expire=5min;

function shannon_entropy(s: string): double
    {
    local n = |s|;
    if ( n == 0 )
        return 0.0;

    local freqs: table[string] of count = {};
    for ( ch in s )
        {
        if ( ch in freqs )
            ++freqs[ch];
        else
            freqs[ch] = 1;
        }

    local ent = 0.0;
    local ln2 = ln(2.0);
    for ( ch_k, cnt in freqs )
        {
        local p = (cnt + 0.0) / (n + 0.0);
        ent -= p * (ln(p) / ln2);
        }
    return ent;
    }

function is_benign_dns_query(q: string): bool
    {
    if ( /_domainkey/ in q || /_dkim/ in q || /_dmarc/ in q )
        return T;
    for ( suf in dns_benign_suffixes )
        {
        if ( |q| >= |suf| && sub_bytes(q, |q| - |suf| + 1, |suf|) == suf )
            return T;
        }
    return F;
    }

function extract_base_domain(labels: string_vec): string
    {
    local n = |labels|;
    if ( n < 2 )
        return "";
    return cat(labels[n - 2], ".", labels[n - 1]);
    }

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
    {
    local q = to_lower(query);
    if ( q == "" || is_benign_dns_query(q) )
        return;

    local labels = split_string(q, /\./);
    if ( |labels| < 3 )
        return;

    local leftmost = labels[0];
    local base_dom = extract_base_domain(labels);

    # 1. High-entropy long subdomain label
    if ( |leftmost| >= dns_entropy_min_label_len )
        {
        local ent = shannon_entropy(leftmost);
        if ( ent >= dns_entropy_threshold )
            {
            NOTICE([
                $note=RemMap::DNS_High_Entropy_Label,
                $conn=c,
                $msg=fmt("High-entropy DNS label (len=%d, entropy=%.2f) for %s from %s", |leftmost|, ent, base_dom, c$id$orig_h),
                $sub="Exfiltration",
                $identifier=cat(c$id$orig_h, base_dom, "entropy"),
            ]);
            }
        }

    # 2. TXT (16) or NULL (10) query burst
    if ( qtype == 16 || qtype == 10 )
        {
        ++dns_txt_counts[c$id$orig_h, base_dom];
        if ( dns_txt_counts[c$id$orig_h, base_dom] >= dns_txt_burst_threshold &&
             ! ([c$id$orig_h, base_dom] in dns_txt_alerted) )
            {
            add dns_txt_alerted[c$id$orig_h, base_dom];
            NOTICE([
                $note=RemMap::DNS_TXT_Tunnel_Burst,
                $conn=c,
                $msg=fmt("DNS TXT/NULL query burst (%d queries) to %s from %s", dns_txt_counts[c$id$orig_h, base_dom], base_dom, c$id$orig_h),
                $sub="Command and Control",
                $identifier=cat(c$id$orig_h, base_dom, "txt-burst"),
            ]);
            }
        }

    # 3. Unique subdomain cardinality spike
    if ( ! ([c$id$orig_h, base_dom] in dns_unique_subs) )
        dns_unique_subs[c$id$orig_h, base_dom] = set();
    add dns_unique_subs[c$id$orig_h, base_dom][leftmost];

    if ( |dns_unique_subs[c$id$orig_h, base_dom]| >= dns_cardinality_threshold &&
         ! ([c$id$orig_h, base_dom] in dns_card_alerted) )
        {
        add dns_card_alerted[c$id$orig_h, base_dom];
        NOTICE([
            $note=RemMap::DNS_Subdomain_Cardinality_Spike,
            $conn=c,
            $msg=fmt("DNS subdomain cardinality spike (%d unique labels) for %s from %s", |dns_unique_subs[c$id$orig_h, base_dom]|, base_dom, c$id$orig_h),
            $sub="Exfiltration",
            $identifier=cat(c$id$orig_h, base_dom, "cardinality"),
        ]);
        }
    }

event ssl_extension_server_name(c: connection, is_orig: bool, names: string_vec)
    {
    if ( ! is_orig || ! enable_doh_detection )
        return;
    if ( c$id$orig_h in allowed_doh_sources )
        return;

    for ( idx, sni in names )
        {
        local d = to_lower(sni);
        if ( d in known_doh_resolvers && ! (d in allowed_doh_resolvers) )
            {
            NOTICE([
                $note=RemMap::DNS_Unauthorized_DoH,
                $conn=c,
                $msg=fmt("Unauthorized DNS-over-HTTPS (DoH) session to %s from %s", d, c$id$orig_h),
                $sub="Command and Control",
                $identifier=cat(c$id$orig_h, d, "doh"),
            ]);
            }
        }
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_doh_detection || c$id$orig_h in allowed_doh_sources )
        return;
    if ( /^\/dns-query(\?|$)/ in unescaped_URI )
        {
        NOTICE([
            $note=RemMap::DNS_Unauthorized_DoH,
            $conn=c,
            $msg=fmt("HTTP DoH /dns-query request to %s from %s", c$id$resp_h, c$id$orig_h),
            $sub="Command and Control",
            $identifier=cat(c$id$orig_h, c$id$resp_h, "doh-http"),
        ]);
        }
    }
