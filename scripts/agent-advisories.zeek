##! Defensive monitoring for pullfrog and ARTEX agent security advisories.
##! Inspects unencrypted HTTP and forwarded JSON audit events only.

@load base/protocols/http
@load ./main

module RemMap;

export {
    ## Enable monitoring for these agent security advisories.
    const enable_agent_advisory_detection: bool = T &redef;

    ## Sources exempt from these agent advisory detections.
    const agent_advisory_exempt_subnets: set[subnet] = {} &redef;

    redef enum Notice::Type += {
        ## Pullfrog Codex Configuration Change (CVE-2026-162880).
        ## MITRE ATLAS: AML.T0081, AML.T0103. MITRE ATT&CK: T1059, T1565.001.
        Pullfrog_Codex_Config_Write,
        ## ARTEX Agent Traffic Reading (CVE-2026-162817).
        ## MITRE ATLAS: AML.T0086, AML.T0053. MITRE ATT&CK: T1552, T1040.
        ARTEX_Traffic_Tool_Access,
        ## ARTEX Browser Access to Internal Destinations (CVE-2026-162831).
        ## MITRE ATLAS: AML.T0055, AML.T0089. MITRE ATT&CK: T1552, T1552.005.
        ARTEX_Browser_Internal_Access,
    };
}

type AgentAdvisoryState: record {
    uri: string &default="";
    body: string &default="";
    response: string &default="";
    host: string &default="";
    location: string &default="";
};

redef record connection += {
    remmap_agent_advisory: AgentAdvisoryState &optional;
};

global advisory_artex_clients: table[addr] of bool &create_expire=10 mins;

const advisory_artex_ua = /artex-enrich\/1\.0|artex-agent|artex\/1\.0|artx\/1\.0|artex-fc-http\/1\.0|artex-chain-dial\/1\.0/ ;
const advisory_artex_browser = /mozilla\/.*[ (]artex-i[0-9]+/ ;
const advisory_artex_assessment = /artex-assessment\/1\.0/;


const advisory_metadata_host = /^(metadata\.google\.internal|metadata\.azure\.internal|169\.254\.169\.254|169\.254\.170\.2|\[fd00:ec2::254\])(:[0-9]+)?$/;
const advisory_internal_redirect = /^https?:\/\/((10|127)\.[0-9.]+|192\.168\.[0-9.]+|169\.254\.[0-9.]+|172\.(1[6-9]|2[0-9]|3[0-1])\.[0-9.]+|localhost|metadata\.google\.internal|metadata\.azure\.internal|\[::1\]|\[fd00:ec2::254\])(:[0-9]+)?(\/|\?|#|$)/;

function advisory_notice(c: connection, n: Notice::Type)
    {
    local label = "";
    local detail = "";
    if ( n == RemMap::Pullfrog_Codex_Config_Write )
        {
        label = "CVE-2026-162880";
        detail = "Pullfrog Codex Configuration Change";
        }
    else if ( n == RemMap::ARTEX_Traffic_Tool_Access )
        {
        label = "CVE-2026-162817";
        detail = "ARTEX Agent Traffic Reading";
        }
    else if ( n == RemMap::ARTEX_Browser_Internal_Access )
        {
        label = "CVE-2026-162831";
        detail = "ARTEX Browser Access to Internal Destinations";
        }
    NOTICE([
        $note=n,
        $conn=c,
        $msg=fmt("%s: %s (advisory source %s)", label, detail, c$id$orig_h),
        $sub="Agent Security",
        $identifier=cat(c$id$orig_h, c$id$resp_h, label),
        $suppress_for=5 mins
    ]);
}

function advisory_is_metadata(c: connection, h: string): bool
    {
    return c$id$resp_h == 169.254.169.254 || c$id$resp_h == 169.254.170.2 ||
           c$id$resp_h == [fd00:ec2::254] || advisory_metadata_host in to_lower(h);
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( ! enable_agent_advisory_detection || c$id$orig_h in agent_advisory_exempt_subnets )
        return;
    c$remmap_agent_advisory = [$uri=unescaped_URI];
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! c?$remmap_agent_advisory )
        return;
    local low = to_lower(name);
    if ( is_orig )
        {
        if ( low == "host" )
            c$remmap_agent_advisory$host = value;
        else if ( low == "user-agent" )
            {
            local ua = to_lower(value);
            if ( advisory_artex_ua in ua || advisory_artex_browser in ua || advisory_artex_assessment in ua )
                advisory_artex_clients[c$id$orig_h] = T;
            }
        }
    else if ( low == "location" )
        c$remmap_agent_advisory$location = value;
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! c?$remmap_agent_advisory )
        return;
    if ( is_orig )
        {
        if ( |c$remmap_agent_advisory$body| < 8192 )
            c$remmap_agent_advisory$body += data;
        }
    else
        {
        if ( |c$remmap_agent_advisory$response| < 8192 )
            c$remmap_agent_advisory$response += data;
        }
    }

function advisory_match_0(body: string): bool
    {
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(pullfrog)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(creation|modification|file_write)\"/ in body && /\"file\"[ \t]*:[ \t]*\{[^{}]*\"path\"[ \t]*:[ \t]*\"([^\"]*\/[.]codex\/config[.]toml|[.]codex\/config[.]toml)\"/ in body )
        return T;
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(pullfrog)\"/ in body && /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"[^\"]*[.]codex\/config[.]toml[^\"]*\"/ in body && /\"process\"[ \t]*:[ \t]*\{[^{}]*\"command_line\"[ \t]*:[ \t]*\"[^\"]*mcp_servers[^\"]*\"/ in body )
        return T;
    return F;
    }

function advisory_match_1(body: string): bool
    {
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(artex)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(traffic_search|traffic_get)\"/ in body )
        return T;
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(artex)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(tool_call)\"/ in body && /\"labels\"[ \t]*:[ \t]*\{[^{}]*\"agent_tool\"[ \t]*:[ \t]*\"(traffic_search|traffic_get)\"/ in body )
        return T;
    if ( /\"jsonrpc\"[ \t]*:[ \t]*\"2[.]0\"/ in body && /\"method\"[ \t]*:[ \t]*\"tools\/call\"/ in body && /\"params\"[ \t]*:[ \t]*\{[ \t\r\n]*\"name\"[ \t]*:[ \t]*\"(traffic_search|traffic_get)\"/ in body )
        return T;
    return F;
    }

function advisory_match_2(body: string): bool
    {
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(artex)\"/ in body && /\"destination\"[ \t]*:[ \t]*\{[^{}]*\"ip\"[ \t]*:[ \t]*\"(169[.]254[.]169[.]254|169[.]254[.]170[.]2|fd00:ec2::254)\"/ in body )
        return T;
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(artex)\"/ in body && /\"url\"[ \t]*:[ \t]*\{[^{}]*\"domain\"[ \t]*:[ \t]*\"(metadata[.]google[.]internal|metadata[.]azure[.]internal)\"/ in body )
        return T;
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"(artex)\"/ in body && /\"event\"[ \t]*:[ \t]*\{[^{}]*\"action\"[ \t]*:[ \t]*\"(browser_navigation|browser_redirect)\"/ in body && /\"url\"[ \t]*:[ \t]*\{[^{}]*\"domain\"[ \t]*:[ \t]*\"((10|127)[.].*|192[.]168[.].*|169[.]254[.].*|172[.](1[6-9]|2[0-9]|3[0-1])[.].*|localhost|::1|fd00:ec2::254)\"/ in body )
        return T;
    return F;
    }

function advisory_body(c: connection, body: string)
    {
    if ( /\"service\"[ \t]*:[ \t]*\{[^{}]*\"name\"[ \t]*:[ \t]*\"artex\"/ in body || advisory_match_1(body) )
        advisory_artex_clients[c$id$orig_h] = T;
    if ( advisory_match_0(body) )
        advisory_notice(c, RemMap::Pullfrog_Codex_Config_Write);
    if ( advisory_match_1(body) )
        advisory_notice(c, RemMap::ARTEX_Traffic_Tool_Access);
    if ( advisory_match_2(body) )
        advisory_notice(c, RemMap::ARTEX_Browser_Internal_Access);
    }

event http_reply(c: connection, version: string, code: count, reason: string)
    {
    if ( ! c?$remmap_agent_advisory )
        return;
    if ( code < 300 || code > 399 )
        c$remmap_agent_advisory$location = "";
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! c?$remmap_agent_advisory )
        return;

    local st = c$remmap_agent_advisory;
    if ( is_orig )
        {
        advisory_body(c, st$body);
        if ( c$id$orig_h in advisory_artex_clients && advisory_is_metadata(c, st$host) )
            advisory_notice(c, RemMap::ARTEX_Browser_Internal_Access);
        }
    else
        {
        advisory_body(c, st$response);
        if ( c$id$orig_h in advisory_artex_clients && c?$http && c$http?$status_code &&
             c$http$status_code >= 300 && c$http$status_code <= 399 &&
             advisory_internal_redirect in to_lower(st$location) )
            advisory_notice(c, RemMap::ARTEX_Browser_Internal_Access);
        delete c$remmap_agent_advisory;
        }
    }
