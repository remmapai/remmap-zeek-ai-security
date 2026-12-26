##! Passive detection and structured logging for Model Context Protocol (MCP)
##! and Agent-to-Agent (A2A) HTTP traffic.

@load base/protocols/http
@load ./main

module RemMap;

export {
    redef enum Log::ID += { AI_PROTOCOL_LOG };

    type AIProtocolInfo: record {
        ts: time &log;
        uid: string &log;
        id: conn_id &log;
        protocol: string &log;
        transport: string &log;
        http_method: string &log &optional;
        host: string &log &optional;
        uri: string &log &optional;
        jsonrpc_method: string &log &optional;
        mcp_protocol_version: string &log &optional;
        has_session_id: bool &log &default=F;
        encrypted: bool &log &default=F;
    };

    ## Toggle notices for plaintext HTTP MCP traffic.
    const enable_mcp_plaintext_notice: bool = T &redef;

    ## Toggle notices for external, unapproved MCP endpoints.
    const enable_mcp_external_notice: bool = T &redef;

    ## Toggle notices for external A2A Agent Card discovery.
    const enable_a2a_discovery_notice: bool = T &redef;

    ## Toggle notices for unencrypted A2A task/message requests.
    const enable_a2a_plaintext_notice: bool = T &redef;

    ## Approved external MCP hostnames (lowercase).
    const allowed_mcp_hosts: set[string] = {} &redef;

    ## Approved external A2A hostnames (lowercase).
    const allowed_a2a_hosts: set[string] = {} &redef;

    ## Internal subnets exempt from plaintext MCP/A2A notices (e.g., loopback/dev).
    const mcp_plaintext_exempt_subnets: set[subnet] = {
        127.0.0.0/8,
        [::1]/128,
    } &redef;
}

type MCPRequestState: record {
    method: string &default="";
    uri: string &default="";
    host: string &default="";
    mcp_version: string &default="";
    has_session_id: bool &default=F;
    accept_sse: bool &default=F;
    content_type: string &default="";
    body_buf: string &default="";
};

redef record connection += {
    remmap_mcp: MCPRequestState &optional;
};

const mcp_uri_pat = /^\/(v[0-9]+\/)?mcp(\/|\?|$)/;
const mcp_sse_uri_pat = /^\/(mcp\/)?sse(\/|\?|$)/;
const a2a_card_uri_pat = /^\/\.well-known\/agent(-card)?\.json(\?|$)/;
const a2a_task_uri_pat = /^\/(v[0-9]+\/)?a2a(\/|\?|$)/;
const jsonrpc_method_pat = /\"method\"[ \t]*:[ \t]*\"[A-Za-z0-9_\/.-]+\"/;

event zeek_init() &priority=5
    {
    Log::create_stream(RemMap::AI_PROTOCOL_LOG, [
        $columns=AIProtocolInfo,
        $path="remmap_ai_protocol",
    ]);
    }

function extract_jsonrpc_method(body: string): string
    {
    local m = find_last(body, jsonrpc_method_pat);
    if ( m == "" )
        return "";
    local parts = split_string(m, /\"/);
    if ( |parts| >= 4 )
        return parts[3];
    return "";
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    c$remmap_mcp = [
        $method=method,
        $uri=unescaped_URI,
    ];
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! is_orig || ! c?$remmap_mcp )
        return;

    if ( name == "HOST" )
        c$remmap_mcp$host = to_lower(split_string(value, /:/)[0]);
    else if ( name == "MCP-SESSION-ID" )
        c$remmap_mcp$has_session_id = T;
    else if ( name == "MCP-PROTOCOL-VERSION" )
        c$remmap_mcp$mcp_version = value;
    else if ( name == "ACCEPT" && /text\/event-stream/ in to_lower(value) )
        c$remmap_mcp$accept_sse = T;
    else if ( name == "CONTENT-TYPE" )
        c$remmap_mcp$content_type = to_lower(value);
    }

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
    {
    if ( ! is_orig || ! c?$remmap_mcp )
        return;
    if ( |c$remmap_mcp$body_buf| < 2048 )
        c$remmap_mcp$body_buf += data;
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! is_orig || ! c?$remmap_mcp )
        return;

    local st = c$remmap_mcp;
    delete c$remmap_mcp;

    local rpc_method = extract_jsonrpc_method(st$body_buf);
    local is_a2a_card = (a2a_card_uri_pat in st$uri);
    local is_a2a_task = (a2a_task_uri_pat in st$uri) ||
                        rpc_method == "tasks/send" ||
                        rpc_method == "tasks/get" ||
                        rpc_method == "message/send" ||
                        rpc_method == "message/stream";
    local is_mcp_sse = (mcp_sse_uri_pat in st$uri) && st$accept_sse;
    local is_mcp_http = st$has_session_id ||
                        st$mcp_version != "" ||
                        (mcp_uri_pat in st$uri);

    if ( ! is_a2a_card && ! is_a2a_task && ! is_mcp_sse && ! is_mcp_http )
        return;

    local proto = "mcp";
    local transport = "streamable-http";
    if ( is_a2a_card )
        {
        proto = "a2a";
        transport = "agent-card";
        }
    else if ( is_a2a_task )
        {
        proto = "a2a";
        transport = "http-jsonrpc";
        }
    else if ( is_mcp_sse )
        {
        proto = "mcp";
        transport = "sse";
        }

    local rec: AIProtocolInfo = [
        $ts=network_time(),
        $uid=c$uid,
        $id=c$id,
        $protocol=proto,
        $transport=transport,
        $http_method=st$method,
        $host=(st$host != "" ? st$host : fmt("%s", c$id$resp_h)),
        $uri=st$uri,
        $has_session_id=st$has_session_id,
        $encrypted=F,
    ];
    if ( rpc_method != "" )
        rec$jsonrpc_method = rpc_method;
    if ( st$mcp_version != "" )
        rec$mcp_protocol_version = st$mcp_version;

    Log::write(RemMap::AI_PROTOCOL_LOG, rec);

    local exempt_plaintext = (c$id$orig_h in mcp_plaintext_exempt_subnets) &&
                             (c$id$resp_h in mcp_plaintext_exempt_subnets);
    local dest_external = ! is_internal_addr(c$id$resp_h);

    if ( proto == "mcp" )
        {
        if ( enable_mcp_plaintext_notice && ! exempt_plaintext )
            {
            NOTICE([
                $note=RemMap::MCP_Unencrypted_HTTP,
                $conn=c,
                $msg=fmt("Plaintext HTTP MCP (%s) traffic to %s%s", transport, rec$host, st$uri),
                $sub="Command and Control",
                $identifier=cat(c$id$orig_h, c$id$resp_h, st$uri),
            ]);
            }

        if ( enable_mcp_external_notice && dest_external && ! (st$host in allowed_mcp_hosts) )
            {
            NOTICE([
                $note=RemMap::MCP_External_Endpoint,
                $conn=c,
                $msg=fmt("Unapproved external MCP endpoint %s%s contacted by %s", rec$host, st$uri, c$id$orig_h),
                $sub="Command and Control",
                $identifier=cat(c$id$orig_h, rec$host),
            ]);
            }
        }
    else if ( proto == "a2a" )
        {
        if ( is_a2a_card && enable_a2a_discovery_notice && dest_external && ! (st$host in allowed_a2a_hosts) )
            {
            NOTICE([
                $note=RemMap::A2A_External_Discovery,
                $conn=c,
                $msg=fmt("External A2A Agent Card discovery to %s%s from %s", rec$host, st$uri, c$id$orig_h),
                $sub="Discovery",
                $identifier=cat(c$id$orig_h, rec$host, st$uri),
            ]);
            }

        if ( is_a2a_task && enable_a2a_plaintext_notice && ! exempt_plaintext )
            {
            NOTICE([
                $note=RemMap::A2A_Unencrypted_Task,
                $conn=c,
                $msg=fmt("Plaintext HTTP A2A task request (%s) to %s%s", (rpc_method != "" ? rpc_method : st$method), rec$host, st$uri),
                $sub="Command and Control",
                $identifier=cat(c$id$orig_h, c$id$resp_h, st$uri),
            ]);
            }
        }
    }
