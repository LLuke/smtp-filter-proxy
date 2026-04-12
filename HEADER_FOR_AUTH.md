To ensure the MTA can actively verify identities and maintain portability across environments, the specification must include an **Identity Resolution** requirement and a **Configuration Schema**.

---

## Technical Specification: RFC-Compliant Traceability

### 1. Configuration Requirements
The program must not use hardcoded values. The following parameters must be loaded from a secure configuration file or environment variables:
* `MTA_HOSTNAME`: The Fully Qualified Domain Name (FQDN) of the server (e.g., `mail.example.com`).
* `SERVER_SECRET`: A high-entropy random string used as a salt for hashing.
* `USER_LIST`: Access to the local source of truth for usernames.

---

### 2. Header Construction Logic
Construct the `Received` header using the **ESMTPA** (Authenticated) or **ESMTP** (Unauthenticated) protocol tags.

**Structure:**
`Received: from [Source_IP] (HELO_Hostname) by [MTA_HOSTNAME] with [Protocol] id [ID_String]; [RFC822_Timestamp]`

**The `ID_String` Namespace:**
* **Authenticated:** `u.[Timer].[Counter].[Hash]`
* **Unauthenticated:** `a.[Timer].[Counter]`

**Components:**
* **Timer/Counter:** High-resolution timestamp and an atomic incrementing integer for per-microsecond uniqueness.
* **Hash Generation:** `HMAC-SHA256(username, SERVER_SECRET)` truncated to the first 12 hex characters.

---

### 3. Identity Resolution (The "User Check")
The program must implement a lookup function to map a found `[Hash]` back to a specific user during audits or abuse investigations.

**Verification Workflow:**
1.  **Extract:** Parse the `ID_String` from the header and isolate the `[Hash]` segment.
2.  **Iterate:** For each user in the `USER_LIST`, compute a temporary hash using the `SERVER_SECRET`.
3.  **Match:** Compare the temporary hash against the `[Hash]` found in the header.
4.  **Result:** If a match is found, the user is identified. If no match is found, the header is either forged or the `SERVER_SECRET` has changed.

---

### 4. Security & Egress Handling
* **Opaque Identifiers:** The use of HMAC with a secret salt ensures the hash is non-invertible for external parties. 
* **Mandatory Stripping:** The MTA **must** remove this specific `Received` header before the message is transmitted to an external MX.
    * *Identification Rule:* Strip headers where the `by` field matches `MTA_HOSTNAME` AND the `id` field matches the `u.` or `a.` structured format.

---

### Summary Table for Developers

| Feature | Requirement | Implementation Detail |
| :--- | :--- | :--- |
| **Storage** | External Config | `MTA_HOSTNAME`, `SERVER_SECRET` |
| **Protocol** | RFC 3848 | Use `ESMTPA` for authenticated sessions |
| **ID Format** | Type-Prefixed | `u.` (Authenticated) vs `a.` (Anonymous) |
| **User Lookup** | Hash Comparison | Re-hash `USER_LIST` with `SERVER_SECRET` to find match |
| **Egress** | Header Stripping | Delete local `Received` header on outbound relay |

