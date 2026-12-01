# Firestore Security Specification (Phase 0 — Payload-First Security TDD)

## 1. Data Invariants
1. **Strict Login & Approval Gate**: No unauthenticated or unapproved user may read, list, create, update, or delete any document in `risks`, `risks/{riskId}/evaluations`, or `risks/{riskId}/actions`.
2. **Public Branding Only**: Only `settings/branding` is publicly readable (`get` only, no `list`), allowing the Login screen to render the organization logo and name without exposing any user or risk data.
3. **Immutable First-Admin Bootstrap**: `settings/bootstrap` can be created at most once when the database is empty, atomically paired with creating `users/{uid}` as `role: 'admin'` and `approved: true`. Subsequent signups cannot claim admin or self-approve unless `settings/branding.autoApproveUsers == true` (still strictly `role: 'reporter'`).
4. **PII Isolation**: `users/{uid}` contains email addresses; `get` is strictly limited to `request.auth.uid == uid` or `isAdmin()`, and `list` is strictly limited to `isAdmin()`.
5. **Exact 5×5 Scoring Integrity**: Every evaluation map (`initialEval`, `currentEval`, and `evaluations/{evalId}`) enforces `severityPeople` ∈ [1..5], `severityProperty` ∈ [1..5], `severityFinal == max(severityPeople, severityProperty)`, `likelihood` ∈ [1..5], `score == severityFinal * likelihood`, and exact 4-tier classification (`acceptable`, `review`, `high`, `critical`).
6. **Role-Gated State Transitions**: Only `reviewer` or `admin` may log `followup`/`residual` re-evaluations, mark mitigation actions `completed`, or set risk `status` to `closed`. Only `admin` may delete risks, delete subcollections, modify `settings/branding`, or modify another user's `role`/`approved` flags.
7. **Terminal Locking & Immutability**: Once a risk reaches `status == 'closed'`, non-admins cannot update it. Evaluation audit entries are immutable (`allow update: if false`). `createdByUid` and `createdAt` are immutable across all collections.
8. **Atomicity Guarantee**: Every newly created evaluation under `risks/{riskId}/evaluations/{evalId}` must synchronously match `getAfter(/databases/$(database)/documents/risks/$(riskId)).data.currentEval.score`.

## 2. The "Dirty Dozen" Adversarial Payloads (All Must Return PERMISSION_DENIED)
1. **Unauthenticated Risk Read**: `GET /risks/risk-1` with `auth: null`.
2. **Unapproved User Risk Read**: `LIST /risks` by user with `users/{uid}.approved == false`.
3. **Self-Assigned Admin Escalation**: `CREATE /users/{uid}` with `{ role: "admin", approved: true }` when `settings/bootstrap` already exists.
4. **Self-Approval Escalation**: `UPDATE /users/{uid}` by reporter changing `{ approved: true }` or `{ role: "reviewer" }`.
5. **Email Spoofing Attack**: `CREATE /users/{uid}` with `role: "admin"` using bootstrapped admin email while `request.auth.token.email_verified == false`.
6. **PII Cross-User Read**: `GET /users/{otherUid}` by an approved non-admin reporter.
7. **Shadow Field Injection**: `CREATE /risks/rsk-1` with extra ghost field `isVerified: true`.
8. **Invalid Score / Out-of-Range Severity**: `CREATE /risks/rsk-2` with `severityPeople: 6` or `score: 5` when `severityFinal: 5, likelihood: 5`.
9. **Reporter Closing a Risk**: `UPDATE /risks/rsk-1` setting `status: "closed"` as a `reporter`.
10. **Non-Admin Deleting a Risk**: `DELETE /risks/rsk-1` as a `reviewer` or `reporter`.
11. **Orphaned / Desynced Evaluation**: `CREATE /risks/rsk-1/evaluations/ev-2` without atomically updating parent `risks/rsk-1.currentEval.score`.
12. **Mutating Closed Risk / Audit Tampering**: `UPDATE /risks/closed-risk` by a `reviewer`, or `UPDATE /risks/rsk-1/evaluations/ev-1` by any user.
