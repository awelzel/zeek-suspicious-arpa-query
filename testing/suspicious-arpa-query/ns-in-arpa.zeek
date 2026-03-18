# @TEST-EXEC: zeek -r $TRACES/ns-8.8.8.in-addr.arpa.pcap $PACKAGE
#
# @TEST-EXEC: btest-diff-cut -m uid id.orig_h id.resp_h id.resp_p service history conn.log
# @TEST-EXEC: test ! -f notice.log
