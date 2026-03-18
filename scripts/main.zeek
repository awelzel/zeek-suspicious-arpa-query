# Report non-PTR queries for ip6.arpa and in-addr.arpa queries as notices.

module DNS;

export {
	redef enum Notice::Type += {
		Suspicious_Arpa_Query,
	};
}

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
	{
	# qtype 1 is A, qtype 28 is AAAA
	if ( qtype != DNS::PTR && /\.(ip6|in-addr)\.arpa$/ in query )
		{
		local nmsg = fmt("%s query for %s (%s)", DNS::query_types[qtype], query, DNS::classes[qclass]);
		# Deduplicate on originator host.
		local identifier = cat(c$id$orig_h, c$id$ctx, qtype, qclass, query);
		NOTICE([$note=Suspicious_Arpa_Query, $conn=c, $msg=nmsg, $identifier=identifier]);
		}
	}
