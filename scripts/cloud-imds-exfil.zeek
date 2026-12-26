##! Cloud metadata credential access (IMDSv1 / GCP / ECS) and plaintext API key
##! leakage detection in unencrypted HTTP traffic (strictly redacting secrets).

@load base/protocols/http
@load ./main

module RemMap;

export {
    ## Enable cloud IMDSv1 / credential metadata access detection.
    const enable_imds_detection: bool = T &redef;

    ## Suppress AWS IMDS alerts when an IMDSv2 session token header is present.
    const imds_ignore_v2: bool = T &redef;

    ## Enable plaintext API key / token leakage detection in HTTP headers and URIs.
    const enable_plaintext_cred_detection: bool = T &redef;

    ## Source subnets exempt from IMDS alerts (if required for legacy tooling).
    const allowed_imds_sources: set[subnet] = {} &redef;
}

type IMDSRequestState: record {
    uri: string &default="";
    host: string &default="";
    has_imdsv2_token: bool &default=F;
};

redef record connection += {
    remmap_imds: IMDSRequestState &optional;
};

const imds_addrs: set[addr] = {
    169.254.169.254,
    169.254.170.2,
};

const imds_hosts: set[string] = {
    "169.254.169.254",
    "169.254.170.2",
    "metadata.google.internal",
};

const aws_imds_cred_pat = /^\/latest\/meta-data\/(iam\/security-credentials|identity-credentials)/;
const gcp_imds_cred_pat = /^\/computeMetadata\/v1\/instance\/service-accounts\//;
const ecs_imds_cred_pat = /^\/v2\/credentials\//;

const aws_key_pat = /AKIA[0-9A-Z]{16}/;
const github_pat_pat = /(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/;
const sk_key_pat = /sk-(proj-|ant-)?[A-Za-z0-9_-]{20,}/;
const xai_key_pat = /xai-[A-Za-z0-9_-]{20,}/;

function classify_secret_kind(s: string): string
    {
    if ( aws_key_pat in s )
        return "aws_access_key";
    if ( github_pat_pat in s )
        return "github_pat";
    if ( xai_key_pat in s )
        return "xai_api_key";
    if ( sk_key_pat in s )
        return "llm_api_key";
    return "";
    }

function emit_redacted_cred_notice(c: connection, kind: string, location: string)
    {
    NOTICE([
        $note=RemMap::Cred_Plaintext_API_Key_HTTP,
        $conn=c,
        $msg=fmt("Plaintext %s detected in unencrypted HTTP %s (value [REDACTED]) from %s to %s", kind, location, c$id$orig_h, c$id$resp_h),
        $sub="Credential Access",
        $identifier=cat(c$id$orig_h, c$id$resp_h, kind, location),
    ]);
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    c$remmap_imds = [
        $uri=unescaped_URI,
    ];

    if ( enable_plaintext_cred_detection )
        {
        local kind = classify_secret_kind(unescaped_URI);
        if ( kind != "" )
            emit_redacted_cred_notice(c, kind, "uri");
        }
    }

event http_header(c: connection, is_orig: bool, original_name: string,
                  name: string, value: string)
    {
    if ( ! is_orig )
        return;

    if ( c?$remmap_imds )
        {
        if ( name == "HOST" )
            c$remmap_imds$host = to_lower(split_string(value, /:/)[0]);
        else if ( name == "X-AWS-EC2-METADATA-TOKEN" && value != "" )
            c$remmap_imds$has_imdsv2_token = T;
        }

    if ( enable_plaintext_cred_detection )
        {
        local kind = classify_secret_kind(value);
        if ( kind != "" )
            emit_redacted_cred_notice(c, kind, fmt("header:%s", original_name));
        }
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! is_orig || ! c?$remmap_imds )
        return;

    local st = c$remmap_imds;
    delete c$remmap_imds;

    if ( ! enable_imds_detection || c$id$orig_h in allowed_imds_sources )
        return;

    local is_imds_target = (c$id$resp_h in imds_addrs) || (st$host in imds_hosts);
    if ( ! is_imds_target )
        return;

    if ( aws_imds_cred_pat in st$uri )
        {
        if ( imds_ignore_v2 && st$has_imdsv2_token )
            return;
        NOTICE([
            $note=RemMap::Cloud_IMDSv1_Credential_Access,
            $conn=c,
            $msg=fmt("AWS IMDSv1 credential metadata access (%s) without session token from %s", st$uri, c$id$orig_h),
            $sub="Credential Access",
            $identifier=cat(c$id$orig_h, "aws-imdsv1", st$uri),
        ]);
        }
    else if ( gcp_imds_cred_pat in st$uri )
        {
        NOTICE([
            $note=RemMap::Cloud_IMDSv1_Credential_Access,
            $conn=c,
            $msg=fmt("GCP metadata service-account credential access (%s) from %s", st$uri, c$id$orig_h),
            $sub="Credential Access",
            $identifier=cat(c$id$orig_h, "gcp-imds", st$uri),
        ]);
        }
    else if ( ecs_imds_cred_pat in st$uri )
        {
        NOTICE([
            $note=RemMap::Cloud_IMDSv1_Credential_Access,
            $conn=c,
            $msg=fmt("AWS ECS task credential metadata access (%s) from %s", st$uri, c$id$orig_h),
            $sub="Credential Access",
            $identifier=cat(c$id$orig_h, "ecs-imds", st$uri),
        ]);
        }
    }
