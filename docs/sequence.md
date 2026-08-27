```mermaid
sequenceDiagram
  participant B as Browser/Authenticator
  participant S as Ceremony API
  participant R as Repository
  B->>S: registration/options
  S->>R: issue expiring challenge
  S-->>B: publicKey options
  B->>S: registration/verify
  S->>S: validate clientData, RP hash, flags, CBOR, COSE, attestation
  S->>R: compare-and-set credential + consume challenge
  S-->>B: credential state
```
