# Suspicious ARPA Query

A tiny Zeek package to create a ``notice.log`` entry when a non-PTR lookup is
observed for a ``ip6.arpa`` or ``in-addr.arpa`` query.

    $ $ zeek -r ./testing/Traces/a-in-arpa.pcap ./scripts/ LogAscii::use_json=T
    $ jq < notice.log
    {
      "ts": 1773826068.290365,
      ...
      "proto": "udp",
      "note": "DNS::Suspicious_Arpa_Query",
      "msg": "AAAA query for 209.148.201.195.in-addr.arpa (C_INTERNET)",
      ...

Based on [Infoblox Blog's Abusing .arpa: The TLD That Isn’t Supposed to Host Anything](https://www.infoblox.com/blog/threat-intelligence/abusing-arpa-the-tld-that-isnt-supposed-to-host-anything/) article.


## Installation

    zkg install suspicious-arpa-query
