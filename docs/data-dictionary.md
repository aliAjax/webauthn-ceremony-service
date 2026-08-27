| Field | Meaning | Retention |
|---|---|---|
| tenant_id | isolation boundary | credential lifetime |
| challenge_id | one ceremony nonce reference | until TTL + 24h |
| credential_id | opaque authenticator credential identifier | credential lifetime |
| sign_count | authenticator monotonic counter | credential lifetime |
| aaguid | authenticator model identifier | credential lifetime |
| status | active, revoked, compromised | audit retention |
| prev_hash/hash | immutable audit chain links | 7 years |
