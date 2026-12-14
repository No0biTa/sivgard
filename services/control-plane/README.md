# Control Plane Service (P1)

Planned stack: Go + Chi + PostgreSQL (`sqlc`).

Responsibilities:
- Application & API key lifecycle (create, rotate, revoke)
- Provider/model route registry & secret references
- Immutable policy lifecycle (draft, approve, publish, rollback)
- Signed policy/config snapshot distribution
- Admin audit & security event queries (`/admin/v1/*`)
