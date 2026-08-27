# Domain model and state machines

```mermaid
stateDiagram-v2
  [*] --> Pending: challenge issued
  Pending --> Consumed: valid verify transaction
  Pending --> Expired: TTL elapsed
  Pending --> Rejected: origin/CBOR/signature failure
```

```mermaid
stateDiagram-v2
  Active --> Suspended: administrative hold
  Suspended --> Active: resume
  Active --> Compromised: counter rollback
  Active --> Revoked: explicit revoke
  Suspended --> Revoked: explicit revoke
```

Aggregates are relying party policy, challenge, credential and recovery set. Challenge and recovery consumption are compare-and-set operations; credential updates use a monotonically increasing version. Audit events form a SHA-256 previous-hash chain. Sensitive payloads (raw challenge, client data, attestation and signature) are never written to logs.
