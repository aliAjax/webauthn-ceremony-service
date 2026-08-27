# WebAuthn/FIDO2 Ceremony Service

纯 Go 1.23 多租户通行密钥仪式服务，覆盖 registration/authentication options 与 verify、凭证撤销、计数器回退检测、恢复码一次性消费、风险事件和哈希链审计。

## 运行

```bash
go test ./...
go vet ./...
go build ./...
go run ./cmd/webauthn-service
```

默认监听 `:8080`。启动时创建演示 RP `login.example.test`，允许 origin `http://localhost:8080`。

## API

`POST /api/v1/relying-parties` 创建 RP；`POST /api/v1/registration/options` 和 `/registration/verify` 执行注册仪式；`POST /api/v1/authentication/options` 和 `/authentication/verify` 执行认证；`POST /api/v1/recovery-codes` 生成恢复码，`PUT` 消费；`POST /api/v1/credentials/{id}/revoke` 撤销凭证；`GET /api/v1/risk-events`、`/audit/events` 查询脱敏事件。`/healthz` 与 `/readyz` 提供探针。

验证流程严格校验 challenge TTL/单次消费、clientDataJSON type/challenge/origin、RP ID SHA-256、UP/UV flags、attested credential CBOR、COSE ES256/RS256/EdDSA 公钥和签名、signCount 回退。未知算法和畸形 CBOR 返回明确错误，不伪造成功。

## 架构

```mermaid
flowchart LR
 client --> transport --> application[ceremony service]
 application --> domain[domain aggregates]
 application --> protocol[CBOR/WebAuthn/COSE]
 application --> store[(repository port)]
 application --> audit[hash-chain audit]
```

生产环境应将内存仓储替换为带事务、唯一约束和乐观锁的适配器，挑战与幂等记录共享存储并配置 Secret 管理。
