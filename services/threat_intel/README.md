# Passive threat-intelligence enrichment

The current IOC module loads local JSON feeds and matches IP indicators against source/destination IP addresses in extracted flow records. It does not contact indicator hosts, resolve domains, download feeds or perform active checks.

Every match retains its source, reference, confidence, expiry and an explicit `provenance_status=unverified`. Feed-provided confidence is not an AegisRadar probability or proof of maliciousness. Expired and not-yet-active indicators do not match.

The included fixture uses documentation-reserved IP space and a `.test` domain. It is synthetic test data, not a live threat feed. SHA-256 and domain indicators are validated and retained but are not yet joined to endpoint file telemetry or DNS events.
