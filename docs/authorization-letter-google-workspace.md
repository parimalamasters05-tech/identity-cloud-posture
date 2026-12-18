# Authorization to Assess: Google Workspace

**Engagement reference:** [ENG-YYYY-NNN]
**Date:** [date]

## Parties

**Client:** [Client legal entity name], [registered address]
**Assessor:** [Assessor legal entity name], [registered address]

## In short

The Assessor will review the settings of the Client's Google Workspace
without changing anything. The Assessor will not read any email, document or
file. No passwords or key files are exchanged. Collected data is encrypted and
deleted within [30] days. The Client can end the Assessor's access at any time.

The sections below set out the details.

## 1. What is covered

The Client authorizes the Assessor to review the settings of this environment,
and no other:

- **Google Workspace:** the account for the primary domain [domain.example]
  (customer ID [customer ID]).

Access to any other system is not authorized, whatever access details the
Client provides.

The Client confirms that it owns or lawfully controls this environment and has
the authority to give this permission.

## 2. What the Assessor will do

- Read settings and account information through Google's official admin
  interfaces, using a dedicated access account (a Google "service account")
  limited to the permissions listed in Schedule A. All of these permissions
  are read-only except one, which Schedule A explains.
- Run these requests under a dedicated admin account,
  [assessment-admin@domain.example], which the Client creates for this
  assessment and deletes afterwards. Google requires requests like these to run
  under an admin account, so every request will appear under that account's
  name in the Client's admin audit log.
- Store the collected data encrypted, analyze it, and write a report.

## 3. What the Assessor will not do

The Assessor will **not**:

- Change any setting, account, permission or data.
- Open or read any email, document, file, chat message or other stored content.
- Try to guess, test, crack, phish or otherwise obtain any user's password.
- Carry out penetration testing, exploits, social engineering,
  denial-of-service testing or any other active security testing.
- Access anything outside section 1, such as devices, networks or on-premises
  systems.
- Keep Client data longer than section 6 allows.

## 4. When access is allowed

Access is allowed from [start date] to [end date] only. Data collection is
planned for [collection date].

The Client can end access at any time. To do so, it deletes the access
account's entry in the Admin console (see Schedule B) and tells the Assessor in
writing. The Assessor will confirm within one business day that access has
stopped.

## 5. How access is set up

The Assessor will never ask for, accept or use any user's password or 2-step
verification code.

- The Assessor creates the access account and gives the Client its client ID.
- The Client's admin authorizes that client ID for exactly the permissions in
  Schedule A. Schedule B shows how.
- No key file is exchanged. The Assessor creates a key for the access account
  only on the collection date and deletes it as soon as collection is finished.
- When the engagement ends, the Assessor deletes the access account and
  confirms this in the deletion confirmation (section 6).

After the assessment, the Client removes the access as described in Schedule B.

## 6. How data is handled

The Assessor's Data Handling Policy: Google Workspace, attached to this letter,
applies. In
summary:

- Only settings and account information are collected. No email or file
  content is collected.
- Data is stored with strong encryption (AES-256).
- The collected data and the findings are deleted within **[30] days** of
  collection, unless both parties agree in writing to keep them longer for a
  follow-up review.
- A log of each request made to Google (time, type and address) is kept for 12
  months. This lets the Client check, against its own audit log, that the
  Assessor only read data.
- The Assessor always sends a written deletion confirmation once the data is
  deleted.

## 7. What the Client receives

- A written report with an executive summary, a prioritized action plan,
  detailed findings with evidence, a mapping to security frameworks, and a
  description of the method used.
- The findings and the collected settings as data files (JSON).
- The log of requests made, to compare with the Client's audit log.
- A walkthrough call of up to [60] minutes.

## 8. Limitations

This engagement is a **technical review of the settings as they were on the
collection date**. It is **not**:

- an audit, and the Assessor is not an auditor;
- a certification against any standard or framework;
- a guarantee that the environment is secure or that every weakness has been
  found;
- legal advice or advice on regulatory compliance.

Any mapping to a framework such as NIST CSF 2.0 is provided only as context for
the Client's own questionnaires. It must not be presented as a statement of
compliance.

## 9. Confidentiality

Each party will keep the other's confidential information confidential. The
report and its findings are the Client's confidential information. The
Assessor's methods, classification scheme, remediation guidance and software
remain the Assessor's property.

## 10. Liability

The Assessor's total liability arising from this engagement is limited to
[the fees paid for this engagement]. Neither party is liable to the other for
indirect or consequential loss. Nothing in this letter limits liability that
cannot be limited by law.

## 11. Contacts

**Client contact:** [name], [title], [email], [phone]
**Assessor contact:** [name], [email], [phone]

The Assessor will tell the Client contact before data collection starts and
again when it is finished.

---

## Schedule A: Permissions requested

The Assessor's software accepts only the permissions below. It also blocks any
request that would change something before the request is sent.

Required:

```
https://www.googleapis.com/auth/admin.directory.domain.readonly          (domains)
https://www.googleapis.com/auth/admin.directory.group.readonly           (groups and their members)
https://www.googleapis.com/auth/admin.directory.orgunit.readonly         (organizational units)
https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly  (admin roles and who holds them)
https://www.googleapis.com/auth/admin.directory.user.readonly            (users and their account settings)
https://www.googleapis.com/auth/admin.directory.user.security            (third-party apps users have approved; see note)
https://www.googleapis.com/auth/admin.reports.audit.readonly             (admin and sign-in activity logs)
https://www.googleapis.com/auth/admin.reports.usage.readonly             (usage statistics, such as 2-step verification enrollment)
https://www.googleapis.com/auth/drive.metadata.readonly                  (file names, owners and sharing settings; not file contents)
```

Optional (if not granted, only the item named is skipped):

```
https://www.googleapis.com/auth/cloud-identity.policies.readonly   (Drive sharing settings)
https://www.googleapis.com/auth/admin.directory.customer.readonly  (organization name for the report cover)
```

**Note on `admin.directory.user.security`, the one permission that is not
read-only:** Google offers no read-only version of it, and it is the only way
to list the third-party apps that staff have approved, which is one of the most
useful parts of this review. It would also allow removing those approvals and
signing users out. The Assessor's software does neither, and the Client can
confirm this in its own admin audit log.

## Schedule B: Setting up and removing access

**To set up access** (Admin console, signed in as a super admin):

1. Create a dedicated super admin account for the assessment, such as
   [assessment-admin@domain.example], with 2-step verification turned on.
2. Go to Security > Access and data control > API controls > Domain-wide
   delegation, and click **Add new**.
3. Enter the client ID provided by the Assessor and the permissions from
   Schedule A, separated by commas.
4. Click **Authorize**.
5. Send the Assessor the dedicated admin account's email address.

**To remove access** (at the end, or at any time):

1. In the same Domain-wide delegation page, delete the access account's entry.
2. Delete the dedicated admin account.

The Assessor deletes the access account itself when the engagement ends.

---

## Signatures

**For the Client**

Name: ____________________  Title: ____________________

Signature: ____________________  Date: ____________________

The signatory confirms they are authorized to grant access to the environment
named in section 1.

**For the Assessor**

Name: ____________________  Title: ____________________

Signature: ____________________  Date: ____________________

*Attachment: Data Handling Policy: Google Workspace*
