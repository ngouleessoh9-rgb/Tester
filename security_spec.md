# Security Specification — Firestore Rules

## 1. Data Invariants
1. **Default-Deny Catch-All**: Every undefined collection/document path is denied read and write (`match /{document=**} { allow read, write: if false; }`).
2. **Ownership Integrity**: Every document in `/danael_accounts/{accountId}` and `/youngboy_profiles/{profileId}` requires `ownerId == request.auth.uid` on create and immutability of `ownerId` and `createdAt` on update.
3. **Verified Authentication**: All reads and writes require `request.auth != null && request.auth.token.email_verified == true`.
4. **Bootstrapped Admin Check**: Admin privilege requires `email_verified == true` AND either membership in `/admins/{uid}` OR verified admin email `fleuriengouleone@gmail.com`.
5. **PII Isolation**: `/users/{userId}/private/{docId}` is readable and writable only by `userId == request.auth.uid` or verified admin.
6. **Temporal & Volumetric Limits**: All IDs match `^[a-zA-Z0-9_\-]+$` (`<= 128`), all strings enforce strict `maxLength` matching `firebase-blueprint.json`, `createdAt == request.time` on create, `updatedAt == request.time` on create and update, and expired YoungBoy profiles lock terminal status `'expired'`.

## 2. "Dirty Dozen" Adversarial Payloads (Must All Return PERMISSION_DENIED)
1. Unauthenticated read/list of `/danael_accounts`.
2. Unverified email user (`email_verified: false`) forging admin email `fleuriengouleone@gmail.com`.
3. Identity spoofing on create: user A sets `ownerId: "userB"` in `/danael_accounts/acc1`.
4. Shadow field injection on create: valid account plus extra `isAdmin: true` field.
5. Shadow field update: user A updates `role` or `ownerId` or `createdAt` on existing document.
6. Oversized document ID poisoning: `accountId` > 128 chars or containing `$`/`.`/`/`.
7. Oversized string field (Denial of Wallet): `ssh_payload` of 5,000 characters (exceeds 1024).
8. Timestamp spoofing: `createdAt` set to past client timestamp instead of `request.time`.
9. Cross-user list scraping: user A queries `/danael_accounts` without `where('ownerId', '==', uid)`.
10. Cross-user PII read: user A reads `/users/userB/private/info`.
11. Self-promotion in `/admins/{uid}` by non-admin user.
12. Terminal state bypass: non-admin modifying an `'expired'` `/youngboy_profiles/{profileId}` document.
