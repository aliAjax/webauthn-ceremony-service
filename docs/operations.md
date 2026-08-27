# Operations and security

SLO target is 99.95% availability with p99 option generation under 100 ms and verification under 300 ms. Capacity planning assumes 500 ceremonies/s per instance; cap client data at 64 KiB, request bodies at 2 MiB, credential IDs at 4096 bytes, and CBOR nesting at 16.

Threats include replay, origin confusion, credential cloning, malicious CBOR, algorithm downgrade, audit disclosure and denial of service. Controls include single-use expiring challenges, exact origin/RP checks, explicit algorithm allowlist, bounded parsing, counter rollback risk events, no-store headers and audit metadata without challenges, signatures or private material.

For disaster recovery, persist RP, credential, challenge/idempotency and audit data in encrypted regional stores, continuously validate backups, and restore audit chain checkpoints before traffic. Runbooks: isolate an AAGUID using tenant policy, revoke affected credentials, expire outstanding challenges, rotate service encryption keys, and require step-up enrollment. During clock anomalies use bounded server skew and reject already expired challenges.
