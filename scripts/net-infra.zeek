##! Network infrastructure control-plane and legacy management protocol detection:
##! plaintext Telnet, SNMPv1/v2c, and unexpected BGP peers.

@load base/protocols/snmp
@load ./main

module RemMap;

export {
    ## Enable detection of plaintext Telnet management sessions (TCP/23).
    const enable_telnet_detection: bool = T &redef;

    ## Hosts permitted to accept Telnet connections (suppresses Net_Telnet_Management).
    const allowed_telnet_hosts: set[addr] = {} &redef;

    ## Enable detection of unencrypted SNMPv1/v2c (UDP/161, UDP/162).
    const enable_plaintext_snmp_detection: bool = T &redef;

    ## Management subnets permitted to poll via SNMPv1/v2c.
    const allowed_snmp_managers: set[subnet] = {} &redef;

    ## Enable detection of unexpected BGP peer connections (TCP/179).
    const enable_bgp_peer_detection: bool = T &redef;

    ## Authorized BGP router peer IPs. Connections where either endpoint is not
    ## in this set trigger Net_Unexpected_BGP_Peer.
    const allowed_bgp_peers: set[addr] = {} &redef;
}

event connection_established(c: connection)
    {
    if ( enable_telnet_detection && c$id$resp_p == 23/tcp )
        {
        if ( ! (c$id$resp_h in allowed_telnet_hosts) )
            {
            NOTICE([
                $note=RemMap::Net_Telnet_Management,
                $conn=c,
                $msg=fmt("Plaintext Telnet management session from %s to %s", c$id$orig_h, c$id$resp_h),
                $sub="Lateral Movement",
                $identifier=cat(c$id$orig_h, c$id$resp_h, "telnet"),
            ]);
            }
        }

    if ( enable_bgp_peer_detection && c$id$resp_p == 179/tcp )
        {
        if ( ! (c$id$orig_h in allowed_bgp_peers && c$id$resp_h in allowed_bgp_peers) )
            {
            NOTICE([
                $note=RemMap::Net_Unexpected_BGP_Peer,
                $conn=c,
                $msg=fmt("Unexpected BGP peer connection on TCP/179 between %s and %s", c$id$orig_h, c$id$resp_h),
                $sub="Impact",
                $identifier=cat(c$id$orig_h, c$id$resp_h, "bgp"),
            ]);
            }
        }
    }

function check_plaintext_snmp(c: connection, header: SNMP::Header, op: string)
    {
    if ( ! enable_plaintext_snmp_detection )
        return;
    if ( header$version != 0 && header$version != 1 )
        return;
    if ( c$id$orig_h in allowed_snmp_managers )
        return;

    local ver = (header$version == 0 ? "SNMPv1" : "SNMPv2c");
    NOTICE([
        $note=RemMap::Net_Plaintext_SNMP,
        $conn=c,
        $msg=fmt("Unencrypted %s %s from %s to %s (community [REDACTED])", ver, op, c$id$orig_h, c$id$resp_h),
        $sub="Discovery",
        $identifier=cat(c$id$orig_h, c$id$resp_h, ver),
    ]);
    }

event snmp_get_request(c: connection, is_orig: bool, header: SNMP::Header, pdu: SNMP::PDU)
    {
    check_plaintext_snmp(c, header, "GetRequest");
    }

event snmp_get_next_request(c: connection, is_orig: bool, header: SNMP::Header, pdu: SNMP::PDU)
    {
    check_plaintext_snmp(c, header, "GetNextRequest");
    }

event snmp_set_request(c: connection, is_orig: bool, header: SNMP::Header, pdu: SNMP::PDU)
    {
    check_plaintext_snmp(c, header, "SetRequest");
    }

event snmp_get_bulk_request(c: connection, is_orig: bool, header: SNMP::Header, pdu: SNMP::BulkPDU)
    {
    check_plaintext_snmp(c, header, "GetBulkRequest");
    }

event snmp_trap(c: connection, is_orig: bool, header: SNMP::Header, pdu: SNMP::TrapPDU)
    {
    check_plaintext_snmp(c, header, "Trap");
    }
