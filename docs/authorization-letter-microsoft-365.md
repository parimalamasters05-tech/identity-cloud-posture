# Authorization to Assess: Microsoft 365

**Engagement reference:** [ENG-YYYY-NNN]
**Date:** [date]

## Parties

**Client:** [Client legal entity name], [registered address]
**Assessor:** [Assessor legal entity name], [registered address]

## 1. Authorization granted

The Client authorizes the Assessor to perform a read-only configuration review
of the following environment, and no other:

- **Microsoft 365:** the Microsoft Entra tenant [tenant name]
  (tenant ID [tenant ID], primary domain [domain.example]).

Access to any other system is not authorized, whatever credentials the Client
provides.

The Client confirms that it owns or lawfully controls this environment and has
the authority to grant this permission.

## 2. What the Assessor will do

- Retrieve configuration and metadata through Microsoft Graph, Microsoft's
  official administrative interface, using an application registered in the
  Client's tenant and limited to the permissions in Schedule B. All of them
  are read-only; one could open file contents, which Schedule B names and
  explains.
- Perform read and list operations only.
- Store the collected data in encrypted form, analyze it, and produce a written
  report.

## 3. What the Assessor will not do

The Assessor will **not**:

- Change any setting, account, permission, or piece of data in the environment.
- Access the contents of any email, document, file, chat message, or other
  stored data.
- Attempt to guess, test, crack, phish, or otherwise obtain any user's password.
- Perform penetration testing, vulnerability exploitation, social engineering,
  denial-of-service testing, or any other active security testing.
- Access systems outside the scope in section 1, including endpoints, networks,
  and on-premises infrastructure.
- Retain client data beyond the periods in section 6.

## 4. Access period

Access is authorized from [start date] to [end date] only. Collection is
expected to take place on [collection date], within that period.

The Client may revoke this authorization at any time by deleting the
application registration, or removing its administrator consent, and notifying
the Assessor in writing. The Assessor will confirm that access has ceased
within one business day.

## 5. Credentials

The Assessor will not request, accept, or use any individual user's password or
second factor. Access is granted only as follows:

- The Client registers a dedicated application in its own tenant, uploads the
  certificate the Assessor supplies (the public key only), and grants
  administrator consent for exactly the permissions in Schedule B.
- The private key stays with the Assessor and is never sent to the Client or
  anyone else. No client secret is created.
- On completion, the Assessor deletes the private key and confirms this in the
  deletion attestation.

Once the assessment is complete, the Client should delete the application
registration: Microsoft Entra admin center > Entra ID > App registrations >
the application > Delete.

## 6. Data handling

Governed by the Assessor's Data Handling Policy, attached to this letter. In
summary:

- Configuration and metadata only. No message or file content is collected.
- Encrypted at rest using AES-256-GCM.
- The configuration snapshot and the findings are destroyed no later than
  **[30] days** after collection, unless a longer period is agreed in writing
  for a follow-up review.
- A record of each request made to Microsoft (its time, type, and address) is
  kept for 12 months, so that the Assessor's read-only behavior can be checked
  against the Client's own logs.
- A written deletion attestation is issued when the data is destroyed.

## 7. Deliverables

- A written report: executive summary, prioritized action plan, detailed
  findings with evidence, framework mapping, and methodology.
- The machine-readable findings file and the underlying configuration snapshot.
- The record of requests made, for comparison with the Client's logs.
- A walkthrough call of up to [60] minutes.

## 8. Limitations

This engagement is a **point-in-time technical configuration review**. It is
**not**:

- an audit, and the Assessor is not an auditor;
- a certification or attestation against any standard or framework;
- a guarantee that the environment is secure, or that all weaknesses have been
  found;
- legal advice, or advice on regulatory compliance.

Any mapping to a framework such as NIST CSF 2.0 is provided as context for the
Client's own questionnaires and must not be presented as a statement of
compliance.

## 9. Confidentiality

Each party will keep the other's confidential information confidential. The
report and its findings are the Client's confidential information. The
Assessor's methodology, scope taxonomy, remediation content library, and
software remain the Assessor's property.

## 10. Liability

The Assessor's total liability arising from this engagement is limited to
[the fees paid for this engagement]. Neither party is liable to the other for
indirect or consequential loss. Nothing in this letter limits liability that
cannot be limited by law.

## 11. Contacts

**Client contact:** [name], [title], [email], [phone]
**Assessor contact:** [name], [email], [phone]

The Assessor will notify the Client contact before collection begins and when
it is complete.

---

## Schedule B: Microsoft 365 permissions requested

Application permissions on Microsoft Graph, granted by administrator consent.
Every request the Assessor's tooling sends is checked before it leaves: only
reads, and only to a fixed list of reviewed Graph endpoints; any request for a
file's contents is refused.

```
Application.Read.All
AuditLog.Read.All
Directory.Read.All
Policy.Read.All
RoleManagement.Read.Directory
SharePointTenantSettings.Read.All
Sites.Read.All
User.Read.All
UserAuthenticationMethod.Read.All
```

All are read-only. Some of the data they read depends on the tenant's license
(sign-in history, for example, needs Microsoft Entra ID P1); where it is not
available, the report says so instead of leaving it out.

**Note on `Sites.Read.All`:** Microsoft offers no permission that lists who a
OneDrive or SharePoint file is shared with without also allowing its contents
to be read. The Assessor's tooling reads only file names and sharing links, and
refuses, before sending, any request for a file's contents. Each request is
recorded so the Client can check this in its own Entra audit and sign-in logs.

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

*Attachment: Data Handling Policy*
