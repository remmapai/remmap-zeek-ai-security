##! Passive shadow-AI and LLM API egress monitoring via TLS SNI and HTTP Host headers.

@load base/protocols/ssl
@load base/protocols/http
@load ./main

module RemMap;

export {
    redef enum Log::ID += { LLM_EGRESS_LOG };

    type LLMEgressInfo: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        provider: string &log;
        domain: string &log;
        channel: string &log;
        approved: bool &log;
    };

    ## Map of external LLM / AI API domains to provider categories.
    const llm_provider_domains: table[string] of string = {
        ["api.openai.com"] = "openai",
        ["api.anthropic.com"] = "anthropic",
        ["generativelanguage.googleapis.com"] = "google-gemini",
        ["aiplatform.googleapis.com"] = "google-vertex",
        ["api.x.ai"] = "xai",
        ["api.mistral.ai"] = "mistral",
        ["api.cohere.com"] = "cohere",
        ["api.cohere.ai"] = "cohere",
        ["api.groq.com"] = "groq",
        ["openrouter.ai"] = "openrouter",
        ["api.deepseek.com"] = "deepseek",
        ["api.together.xyz"] = "together",
        ["api.fireworks.ai"] = "fireworks",
        ["api.replicate.com"] = "replicate",
        ["api.perplexity.ai"] = "perplexity",
        ["api-inference.huggingface.co"] = "huggingface",
        ["router.huggingface.co"] = "huggingface",
    } &redef;

    ## Approved LLM API domains (suppresses Shadow_AI_Egress notices).
    const allowed_llm_domains: set[string] = {} &redef;

    ## Approved source subnets permitted to call external LLM APIs (e.g., AI gateway).
    const allowed_llm_sources: set[subnet] = {} &redef;

    ## Approved provider categories (e.g., "openai", "anthropic", "aws-bedrock").
    const allowed_llm_providers: set[string] = {} &redef;

    ## Enable Shadow_AI_Egress notices for unapproved LLM API calls.
    const enable_shadow_ai_notice: bool = T &redef;

    ## Number of unapproved LLM sessions per source IP within 5 minutes that triggers a burst notice.
    const llm_burst_threshold: count = 15 &redef;
}

global llm_burst_counts: table[addr] of count &default=0 &create_expire=5min;
global llm_burst_alerted: set[addr] &create_expire=5min;

const bedrock_host_pat = /^bedrock(-runtime)?\.[a-z0-9-]+\.amazonaws\.com$/;

event zeek_init() &priority=5
    {
    Log::create_stream(RemMap::LLM_EGRESS_LOG, [
        $columns=LLMEgressInfo,
        $path="remmap_llm_egress",
    ]);
    }

function lookup_llm_provider(domain: string): string
    {
    local d = to_lower(domain);
    if ( d in llm_provider_domains )
        return llm_provider_domains[d];
    if ( bedrock_host_pat in d )
        return "aws-bedrock";
    return "";
    }

function handle_llm_egress(c: connection, domain: string, channel: string)
    {
    local d = to_lower(domain);
    local provider = lookup_llm_provider(d);
    if ( provider == "" )
        return;

    local approved = (d in allowed_llm_domains) ||
                     (provider in allowed_llm_providers) ||
                     (c$id$orig_h in allowed_llm_sources);

    Log::write(RemMap::LLM_EGRESS_LOG, [
        $ts=network_time(),
        $uid=c$uid,
        $id=c$id,
        $provider=provider,
        $domain=d,
        $channel=channel,
        $approved=approved,
    ]);

    if ( ! approved && enable_shadow_ai_notice )
        {
        NOTICE([
            $note=RemMap::Shadow_AI_Egress,
            $conn=c,
            $msg=fmt("Unapproved LLM API egress (%s) to %s via %s from %s", provider, d, channel, c$id$orig_h),
            $sub="Exfiltration",
            $identifier=cat(c$id$orig_h, d),
        ]);

        ++llm_burst_counts[c$id$orig_h];
        if ( llm_burst_counts[c$id$orig_h] >= llm_burst_threshold &&
             ! (c$id$orig_h in llm_burst_alerted) )
            {
            add llm_burst_alerted[c$id$orig_h];
            NOTICE([
                $note=RemMap::Shadow_AI_Burst_Egress,
                $conn=c,
                $msg=fmt("Burst of %d unapproved LLM API sessions from %s (latest: %s)", llm_burst_counts[c$id$orig_h], c$id$orig_h, d),
                $sub="Exfiltration",
                $identifier=cat(c$id$orig_h, "llm-burst"),
            ]);
            }
        }
    }

event ssl_extension_server_name(c: connection, is_orig: bool, names: string_vec)
    {
    if ( ! is_orig )
        return;
    for ( idx, sni in names )
        handle_llm_egress(c, sni, "tls-sni");
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! is_orig || name != "HOST" )
        return;
    local host = split_string(value, /:/)[0];
    handle_llm_egress(c, host, "http-host");
    }
