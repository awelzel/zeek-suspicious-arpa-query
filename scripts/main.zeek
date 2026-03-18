# Report non-PTR queries for ip6.arpa and in-addr.arpa queries as notices.

module SuspiciousArpa;

export {
	redef enum Notice::Type += {
		Query_In_Reverse_Zone,
	};
}

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
	{
	# qtype 1 is A, qtype 28 is AAAA
	if ( qtype != DNS::PTR && (ends_with(query, ".ip6.arpa") || ends_with(query, ".in-addr.arpa")) )
		{
		local nmsg = fmt("%s query for %s (%s)", DNS::query_types[qtype], query, DNS::classes[qclass]);
		# Deduplicate on originator host.
		local identifier = cat(c$id$orig_h, c$id$ctx, qtype, qclass, query);
		NOTICE([$note=Query_In_Reverse_Zone, $conn=c, $msg=nmsg, $identifier=identifier]);
		}
	}
