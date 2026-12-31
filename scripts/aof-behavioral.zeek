##! Agentic Offensive Framework (AOF) behavioral tempo, AI-platform exploitation
##! probe, and framework artifact detection (ARTEX, CyberStrikeAI, PentAGI,
##! HexStrike AI, Strix, Cairn, Hermes Agent, and rebranded forks).

@load base/protocols/http
@load ./main

module RemMap;

export {
    ## Enable AOF behavioral and artifact detections.
    const enable_aof_detection: bool = T &redef;

    ## Authorized pentest/scanner subnets exempt from AOF notices (supports /32 for single IPs).
    const allowed_aof_scanners: set[subnet] = {} &redef;

    ## Authorized pentest/scanner individual IP addresses exempt from AOF notices.
    const allowed_aof_scanner_addrs: set[addr] = {} &redef;

    ## Minimum distinct normalized User-Agent tool families within aof_window to raise AOF_Tool_Family_Burst.
    const aof_min_tool_families: count = 3 &redef;

    ## Minimum HTTP requests within aof_window alongside aof_min_tool_families to raise AOF_Tool_Family_Burst.
    const aof_min_requests: count = 15 &redef;

    ## Rolling observation window for AOF tool-family burst detection.
    const aof_window: interval = 60 secs &redef;

    ## Suppression interval for repeated AOF_Tool_Family_Burst notices per source IP.
    const aof_burst_suppress_interval: interval = 5 mins &redef;
}

type AOFBurstState: record {
    first_seen: time;
    req_count: count &default=0;
    families: set[string];
    alerted: bool &default=F;
};

global aof_burst_tracker: table[addr] of AOFBurstState &create_expire=2 mins;

## Normalized User-Agent tool family patterns (checked in specific-to-general order).
const ua_curl_pat = /curl\//;
const ua_python_pat = /(python-requests|python-httpx|aiohttp|python-urllib|urllib3)/;
const ua_scanner_pat = /(go-http-client|nuclei|sqlmap|ffuf|feroxbuster|gobuster|nikto|httpx|nmap|masscan)/;
const ua_cloud_cli_pat = /(aws-cli|boto3|botocore|gcloud|azure-cli|terraform)/;
const ua_wget_pat = /wget\//;
const ua_powershell_pat = /(powershell|winhttp)/;
const ua_browser_pat = /(mozilla\/|chrome\/|safari\/|firefox\/|edg\/)/;

## AI-platform exploitation probe URI patterns (Ray, Langflow, LiteLLM, Dify, Flowise).
const aof_ray_jobs_pat = /^\/api\/jobs(\/|$|\?)/;
const aof_langflow_validate_pat = /^\/api\/v1\/validate\/code(\/|$|\?)/;
const aof_litellm_admin_pat = /^\/(key\/generate|model\/new|global\/spend\/reset|config\/update)(\/|$|\?)/;
const aof_dify_setup_pat = /^\/console\/api\/(setup|activate)(\/|$|\?)/;
const aof_flowise_rce_pat = /^\/api\/v1\/(node-load-method|export-import)(\/|$|\?)/;

## Explicit AOF framework header/UA/URI artifact patterns.
const aof_artifact_hdr_pat = /(hexstrike|cyberstrikeai|pentagi|strix-agent|fastmcp-pentest)/;
const aof_legacy_artex_ua_pat = /(artex_ua|artex\/)/;
## ARTEX and fork User-Agents; checked only against the User-Agent header.
## Sources: https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
##          https://www.fortiguard.com/outbreak-alert/artex
##          https://stopartex.com
const aof_artex_ua_pat = /(artex-enrich\/1\.0|artex-agent|artex\/1\.0|artx\/1\.0|antifox|scopeweaver)/;
const aof_artifact_uri_pat = /(\/app\/data\/tasks\/|\/hexstrike(\/|$|\?)|\/fastmcp\/tools\/exec)/;

function is_allowed_aof_scanner(a: addr): bool
    {
    if ( a in allowed_aof_scanners || a in allowed_aof_scanner_addrs )
        return T;
    return F;
    }

function classify_ua_family(ua: string): string
    {
    local low = to_lower(ua);
    if ( aof_artex_ua_pat in low )
        return "artex";
    if ( ua_curl_pat in low )
        return "curl";
    if ( ua_python_pat in low )
        return "python-http";
    if ( ua_scanner_pat in low )
        return "go-scanner";
    if ( ua_cloud_cli_pat in low )
        return "cloud-cli";
    if ( ua_wget_pat in low )
        return "wget";
    if ( ua_powershell_pat in low )
        return "powershell";
    if ( ua_browser_pat in low )
        return "browser";
    return "";
    }

function classify_ai_platform_probe(uri: string): string
    {
    local low = to_lower(uri);
    if ( aof_ray_jobs_pat in low )
        return "ray-jobs-api";
    if ( aof_langflow_validate_pat in low )
        return "langflow-validate-code";
    if ( aof_litellm_admin_pat in low )
        return "litellm-admin-api";
    if ( aof_dify_setup_pat in low )
        return "dify-console-setup";
    if ( aof_flowise_rce_pat in low )
        return "flowise-api-rce";
    return "";
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_aof_detection )
        return;

    local src = c$id$orig_h;
    if ( is_allowed_aof_scanner(src) )
        return;

    local platform = classify_ai_platform_probe(unescaped_URI);
    if ( platform != "" )
        {
        NOTICE([
            $note=RemMap::AOF_AI_Platform_Exploit_Probe,
            $conn=c,
            $msg=fmt("AOF AI-platform exploitation probe (%s) %s %s from %s to %s", platform, method, unescaped_URI, src, c$id$resp_h),
            $sub="Initial Access",
            $identifier=cat(src, c$id$resp_h, platform),
        ]);
        }

    local low_uri = to_lower(unescaped_URI);
    if ( aof_artifact_uri_pat in low_uri )
        {
        NOTICE([
            $note=RemMap::AOF_Framework_Artifact,
            $conn=c,
            $msg=fmt("Agentic Offensive Framework URI artifact (%s) from %s to %s", unescaped_URI, src, c$id$resp_h),
            $sub="Execution",
            $identifier=cat(src, c$id$resp_h, "uri-artifact"),
        ]);
        }
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! enable_aof_detection || ! is_orig )
        return;

    local src = c$id$orig_h;
    if ( is_allowed_aof_scanner(src) )
        return;

    local low_name = to_lower(name);
    local low_val = to_lower(value);
    if ( name == "USER-AGENT" && aof_artex_ua_pat in low_val )
        {
        NOTICE([
            $note=RemMap::AOF_Framework_Artifact,
            $conn=c,
            $msg=fmt("High severity: ARTEX, AntiFox, or ScopeWeaver HTTP User-Agent (%s) from %s to %s", value, src, c$id$resp_h),
            $sub="Reconnaissance",
            $identifier=cat(src, c$id$resp_h, "artex-ua"),
        ]);
        }
    else if ( aof_artifact_hdr_pat in low_name || aof_artifact_hdr_pat in low_val || ( name == "USER-AGENT" && aof_legacy_artex_ua_pat in low_val ) )
        {
        NOTICE([
            $note=RemMap::AOF_Framework_Artifact,
            $conn=c,
            $msg=fmt("Agentic Offensive Framework HTTP header artifact (%s) from %s to %s", original_name, src, c$id$resp_h),
            $sub="Reconnaissance",
            $identifier=cat(src, c$id$resp_h, "hdr-artifact", original_name),
        ]);
        }

    if ( name != "USER-AGENT" )
        return;

    local fam = classify_ua_family(value);
    if ( fam == "" )
        return;

    local now = network_time();
    if ( src !in aof_burst_tracker || (now - aof_burst_tracker[src]$first_seen) > aof_window )
        {
        local empty_fams: set[string] = set();
        aof_burst_tracker[src] = [
            $first_seen=now,
            $req_count=0,
            $families=empty_fams,
            $alerted=F,
        ];
        }

    local st = aof_burst_tracker[src];
    ++st$req_count;
    add st$families[fam];

    if ( ! st$alerted && st$req_count >= aof_min_requests && |st$families| >= aof_min_tool_families )
        {
        st$alerted = T;
        local fam_list = "";
        for ( f in st$families )
            fam_list = fam_list == "" ? f : fmt("%s,%s", fam_list, f);

        NOTICE([
            $note=RemMap::AOF_Tool_Family_Burst,
            $conn=c,
            $msg=fmt("AOF multi-tool HTTP burst from %s (%d requests across %d tool families [%s] within %s)", src, st$req_count, |st$families|, fam_list, aof_window),
            $sub="Reconnaissance",
            $identifier=cat(src),
            $suppress_for=aof_burst_suppress_interval,
        ]);
        }
    }
