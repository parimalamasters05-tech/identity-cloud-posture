# Authorization to Assess: Google Workspace

**Engagement reference:** [ENG-YYYY-NNN]
**Date:** [date]

## Parties

**Client:** [Client legal entity name], [registered address]
**Assessor:** [Assessor legal entity name], [registered address]

## 1. Authorization granted

The Client authorizes the Assessor to perform a read-only configuration review
of the following environment, and no other:

- **Google Workspace:** the tenant for the primary domain [domain.example]
  (customer ID [customer ID]).

Access to any other system is not authorized, whatever credentials the Client
provides.

The Client confirms that it owns or lawfully controls this environment and has
the authority to grant this permission.

## 2. What the Assessor will do

- Retrieve configuration and metadata through Google's official administrative
  APIs, using a service account restricted to the scopes in Schedule A. All of
  them are read-only except one, which Schedule A names and explains.
- Make requests on behalf of the Client's administrator account
  [admin@domain.example], as Google requires for this kind of access. These
  requests will appear under that account's name in the Client's admin audit
  log.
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

The Client may revoke this authorization at any time by removing the service
account's domain-wide delegation and notifying the Assessor in writing. The
Assessor will confirm that access has ceased within one business day.

## 5. Credentials

The Assessor will not request, accept, or use any individual user's password or
second factor. Access is granted only as follows:

- The Client creates a dedicated service account and grants it domain-wide
  delegation for exactly the scopes in Schedule A.
- The Client sends the service account's key file to the Assessor by
  [agreed secure method]. It is never sent as a plain email attachment.
- On completion, the Assessor deletes its copy of the key file and confirms
  this in the deletion attestation.

Once the assessment is complete, the Client should:

1. Remove the service account's entry under Admin console > Security > Access
   and data control > API controls > Domain-wide delegation.
2. Delete the service account and its key, and the Google Cloud project if it
   was created only for this assessment.

## 6. Data handling

Governed by the Assessor's Data Handling Policy, attached to this letter. In
summary:

- Configuration and metadata only. No message or file content is collected.
- Encrypted at rest using AES-256-GCM.
- The configuration snapshot and the findings are destroyed no later than
  **[30] days** after collection, unless a longer period is agreed in writing
  for a follow-up review.
- A record of each request made to Google (its time, type, and address) is
  kept for 12 months, so that the Assessor's read-only behavior can be checked
  against the Client's own audit log.
- A written deletion attestation is issued when the data is destroyed.

## 7. Deliverables

- A written report: executive summary, prioritized action plan, detailed
  findings with evidence, framework mapping, and methodology.
- The machine-readable findings file and the underlying configuration snapshot.
- The record of requests made, for comparison with the Client's audit log.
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

## Schedule A: Google Workspace scopes requested

Every scope below is on an allowlist that the Assessor's tooling enforces
before authenticating, and requests that would change anything (POST, PUT,
PATCH, DELETE) are additionally blocked before they are sent.

Required:

```
https://www.googleapis.com/auth/admin.directory.domain.readonly
https://www.googleapis.com/auth/admin.directory.group.readonly
https://www.googleapis.com/auth/admin.directory.orgunit.readonly
https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly
https://www.googleapis.com/auth/admin.directory.user.readonly
https://www.googleapis.com/auth/admin.directory.user.security
https://www.googleapis.com/auth/admin.reports.audit.readonly
https://www.googleapis.com/auth/admin.reports.usage.readonly
https://www.googleapis.com/auth/drive.metadata.readonly
```

Drive access is limited to file names, owners and sharing settings; the scope
does not allow reading the contents of any file.

Optional (if not granted, only the named item is skipped):

```
https://www.googleapis.com/auth/cloud-identity.policies.readonly   (Drive sharing settings)
https://www.googleapis.com/auth/admin.directory.customer.readonly  (organization name for the report cover)
```

**Note on `admin.directory.user.security`, the one scope that is not
read-only:** Google publishes no read-only version of it. It is the only scope
that allows listing the third-party applications staff have authorized, which
is one of the most valuable parts of this assessment. It would also permit
revoking those authorizations and signing users out; the Assessor's tooling
does neither. The tooling blocks requests that would change anything before
they are sent, and records every request made, so that the Client can verify
read-only behavior independently in its own admin audit log.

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
