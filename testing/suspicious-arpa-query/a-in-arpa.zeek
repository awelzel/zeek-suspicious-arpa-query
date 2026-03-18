# @TEST-EXEC: zeek -r $TRACES/a-in-arpa.pcap $PACKAGE
#
# @TEST-EXEC: btest-diff-cut -m uid id.orig_h id.resp_h id.resp_p service history conn.log
# @TEST-EXEC: btest-diff-cut -m uid id.orig_h id.resp_h id.resp_p note msg sub src dst p n notice.log
