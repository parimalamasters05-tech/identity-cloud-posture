# Authorization to Assess: Amazon Web Services

**Engagement reference:** [ENG-YYYY-NNN]
**Date:** [date]

## Parties

**Client:** [Client legal entity name], [registered address]
**Assessor:** [Assessor legal entity name], [registered address]

## 1. Authorization granted

The Client authorizes the Assessor to perform a read-only configuration review
of the following environment, and no other:

- **Amazon Web Services:** the AWS account [12-digit account ID]
  ([account alias]), identity and storage-exposure settings only, in all
  regions.

Access to any other system or AWS account is not authorized, whatever
credentials the Client provides.

The Client confirms that it owns or lawfully controls this environment and has
the authority to grant this permission.

## 2. What the Assessor will do

- Read configuration with Prowler, an open-source assessment tool, through a
  role in the Client's account that holds only the AWS-managed policies in
  Schedule C.
- Import Prowler's results into the Assessor's own tooling, which itself makes
  no request to AWS. Prowler's raw results file is deleted once imported.
- Perform read and list operations only.
- Store the collected data in encrypted form, analyze it, and produce a written
  report.

## 3. What the Assessor will not do

The Assessor will **not**:

- Change any setting, account, permission, resource, or piece of data in the
  environment.
- Access the contents of any stored object, database, or other stored data.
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
assessment role, or removing the Assessor from its trust policy, and notifying
the Assessor in writing. The Assessor will confirm that access has ceased
within one business day.

## 5. Credentials

The Assessor will not request, accept, or use any individual user's password,
access key, or second factor. Access is granted only as follows:

- The Client creates a dedicated role holding only the policies in Schedule C.
- The role can be assumed only by the Assessor's AWS identity
  [Assessor's AWS identity ARN], and only with the external ID agreed for this
  engagement ([external ID]).
- The Assessor's AWS identity has no other rights in the Client's account.

Once the assessment is complete, the Client should delete the assessment role:
IAM > Roles > the role > Delete.

## 6. Data handling

Governed by the Assessor's Data Handling Policy, attached to this letter. In
summary:

- Configuration and metadata only. No stored object or database content is
  collected.
- Encrypted at rest using AES-256-GCM.
- The configuration snapshot and the findings are destroyed no later than
  **[30] days** after collection, unless a longer period is agreed in writing
  for a follow-up review.
- A written deletion attestation is issued when the data is destroyed.

## 7. Deliverables

- A written report: executive summary, prioritized action plan, detailed
  findings with evidence, framework mapping, and methodology.
- The machine-readable findings file and the underlying configuration snapshot.
- The start time of the scan, so the Client can review every request in its
  own CloudTrail.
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

## Schedule C: Amazon Web Services access requested

A role in the Client's account, assumable by the Assessor only with the agreed
external ID, holding only these AWS-managed policies:

```
arn:aws:iam::aws:policy/SecurityAudit
arn:aws:iam::aws:policy/job-function/ViewOnlyAccess
```

AWS designed both for security review and viewing configuration; neither allows
any change. The reading is done by Prowler, an open-source tool, outside the
Assessor's own request controls; one of the checks run with every scan confirms
that the role holds only these two policies. Every request is recorded in the
Client's own CloudTrail, and the Assessor supplies the scan's start time so the
Client can review it.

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
