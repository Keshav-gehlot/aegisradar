# Offline flow extractor

This package reads PCAP/PCAPNG capture files only. It does not open live interfaces or initiate network traffic.

- Aggregates IPv4 and IPv6 packets by bidirectional 5-tuple.
- Extracts TCP/UDP ports and includes other IP protocols with ports set to zero.
- Splits a reused 5-tuple after the configurable idle timeout (default 60 seconds).
- Emits the baseline model feature fields, protocol and flow metadata as JSON.

Usage:

```powershell
python -m pip install -r services/flow_extractor/requirements.txt
python services/flow_extractor/extract.py .\captures\authorized-lab.pcap --out artifacts\flows.json
```

The output is **unlabelled**. Add independently verified labels and capture provenance before using it for supervised training. A PCAP flow record is not itself ground truth for an attack.
