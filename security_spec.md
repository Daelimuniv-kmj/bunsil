# Security Specification & Payload-First TDD (`lost_items`)

## 1. Data Invariants
1. A `LostItem` document in `/lost_items/{itemId}` cannot exist without a verified authenticated owner (`ownerId == request.auth.uid`) and verified email (`request.auth.token.email_verified == true`).
2. `itemId` must be a valid alphanumeric/underscore/hyphen identifier (`^[a-zA-Z0-9_\-]+$`, max 128 chars).
3. `status` must start as `"보관중"` on creation, and can only transition to `"반환 완료"` on update. Once `"반환 완료"`, no further updates are permitted (terminal state lock).
4. `itemName` (1..100 chars), `category` (1..60 chars), and `foundLocation` (1..120 chars) must be non-empty bounded strings.
5. `createdAt` and `updatedAt` must strictly equal `request.time` on creation; `createdAt` and `ownerId` are immutable on update, and `updatedAt` must equal `request.time`.
6. List and get queries are strictly scoped to `resource.data.ownerId == request.auth.uid`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated Create**: `auth: null` creating `/lost_items/item1` -> `PERMISSION_DENIED`.
2. **Unverified Email Create**: `email_verified: false` creating `/lost_items/item1` -> `PERMISSION_DENIED`.
3. **Identity Spoofing on Create**: `ownerId: "victim_uid"` while `auth.uid == "attacker_uid"` -> `PERMISSION_DENIED`.
4. **Status Shortcutting on Create**: `status: "반환 완료"` on initial create -> `PERMISSION_DENIED`.
5. **Shadow / Ghost Field Injection on Create**: Extra key `isAdmin: true` in payload -> `PERMISSION_DENIED`.
6. **Resource Exhaustion (1MB String)**: `itemName` of length 2000 chars -> `PERMISSION_DENIED`.
7. **Invalid Path ID Poisoning**: Document ID `item$invalid!@#` or 200-char ID -> `PERMISSION_DENIED`.
8. **Client-Spoofed Timestamp**: `createdAt: "2020-01-01T00:00:00Z"` instead of `request.time` -> `PERMISSION_DENIED`.
9. **Unauthorized Read / List Scraping**: Attacker querying `/lost_items` where `ownerId != attacker_uid` -> `PERMISSION_DENIED`.
10. **Cross-User Update**: Attacker attempting to mark victim's item `"반환 완료"` -> `PERMISSION_DENIED`.
11. **Terminal State Reversal**: Owner attempting to change `"반환 완료"` back to `"보관중"` -> `PERMISSION_DENIED`.
12. **Immutable Field Tampering on Update**: Owner modifying `itemName`, `ownerId`, or `createdAt` during return update -> `PERMISSION_DENIED`.
