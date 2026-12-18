# Data Handling Policy: Google Workspace

This policy explains what the Assessor does with the Client's data during a
Google Workspace settings review. It is attached to, and forms part of, the
authorization letter.

## In short

- We collect **settings and account information only**. We never read email,
  documents, files or chats.
- Everything we collect is **encrypted** and **deleted within [30] days**.
- Only the named assessor can see the data. It is never shared, sold or used to
  train AI.
- We keep a log of every request we made to Google for 12 months, so you can
  check that we only read data.
- If anything goes wrong, we tell you **within 24 hours**.

## 1. What we collect

- **User accounts:** email address, name, when the account was created and
  last signed in, whether it is suspended, and its organizational unit.
- **Admin roles:** which roles exist and who holds them.
- **2-step verification:** whether each user has it turned on and, where
  Google shows it, whether they use a security key.
- **Third-party apps:** which apps users have approved, and what access each
  app was given.
- **Groups:** names, addresses and number of members.
- **Publicly shared Drive files:** for files already shared with anyone who has
  the link, only the file name, type, owner and date last changed.
- **Activity logs:** only whether admin, sign-in and app-access logs are
  available, not what is in them.

## 2. What we never collect

- The contents of any email, document, spreadsheet, file or chat message.
- Attachments, or links that would open file contents.
- Passwords, 2-step verification codes, or sign-in tokens.
- Home addresses, personal phone numbers, recovery contacts, employee IDs or HR
  fields.
- Anything outside the Google Workspace account named in the authorization
  letter.

Our software is built so that it cannot store anything else: each part of it
keeps only a fixed list of fields and throws the rest away before saving.
Automated tests check this every time the software is changed.

## 3. How we protect it

- **Encrypted storage:** collected data is saved with strong encryption
  (AES-256). The encryption key is kept in a secret manager, separate from the
  data.
- **Encrypted devices:** every device that holds Client data has full-disk
  encryption turned on.
- **Locked-down files:** every file about the Client can be opened only by the
  assessor's own user account.
- **Separate per client:** each client's data has its own folder and its own
  encryption key, so one client's data can never end up in another client's
  report.
- **Safe delivery:** the report reaches the Client only through an encrypted
  channel limited to the named Client contacts. It is never sent as a plain
  email attachment or through a public link.
- **Clean logs:** our software's logs partly mask email addresses and remove
  keys and tokens.

The report and findings files are not encrypted by our software, because the
Client needs to open them with ordinary programs. They are protected by the
measures above.

## 4. How long we keep it

| What | How long |
|---|---|
| Collected settings | **[30] days** after collection |
| Findings | **[30] days** after collection |
| The report | [period agreed in the letter]. The Client keeps its own copy. |
| Log of requests made to Google | **12 months**, as proof that we only read data |

Data is kept longer than [30] days only if both parties agree in writing, for
example for a follow-up review that compares results over time.

## 5. How we delete it

- Our software deletes each file when its time in section 4 is up. It
  overwrites the file before deleting it.
- On modern drives (SSDs), overwriting cannot fully guarantee that the old data
  is gone. That is why the short retention period, encryption and full-disk
  encryption are the main protections.
- When the engagement ends, we also delete the encryption key, so any copy left
  behind (in a backup, for example) can no longer be read.
- We always send the Client a **deletion confirmation**. It lists what was
  deleted and when. It also confirms that the access key and the access
  account we used have been deleted.

## 6. Who can see it

Only the named assessor delivering the engagement. The Client's data is:

- not shared with anyone else, including subcontractors;
- not used to train any AI model;
- not used for marketing or benchmarking;
- not combined with other clients' data in any way that could identify the
  Client or any person.

## 7. How access works

- We never ask for, accept or use any user's password or 2-step verification
  code.
- We create the access account ourselves and give the Client only its client
  ID. **No key file is ever sent between us.**
- We create a key for the access account only on the collection date and
  delete it as soon as collection is finished. Until then it can be opened
  only by the assessor.
- The Client can end our access at any time by deleting one entry in the Admin
  console (see Schedule B of the letter).
- After the assessment, the Client deletes that entry and the dedicated admin
  account. We delete the access account when the engagement ends.

## 8. Read-only

Our software only reads. It is protected in three separate ways:

1. It accepts only the permissions listed in the letter, and checks them before
   connecting.
2. It blocks any request that would change something before the request is
   sent.
3. An automated check fails the build if anyone adds code that could change
   data.

One permission, `admin.directory.user.security`, allows more than our software
does. The letter explains why it is needed.

We record every request we make and give the Client that record, so it can be
compared with the Client's own admin audit log.

Even read-only work has some visible effects: our requests use part of the
Client's Google API quota and appear in the Client's audit logs.

## 9. Personal data

Some of what we collect, such as names and email addresses, is personal data
under privacy laws like GDPR.

- The Client decides how this data is used (the Client is the "controller").
- We use it only to deliver the agreed review (we are the "processor").
- The data stays in [country/region] unless the Client agrees otherwise.
- Requests from individuals about their data are handled by the Client. We
  will help, and confirm deletion when asked.
- [Where GDPR or a similar law applies, a Data Processing Agreement is signed
  alongside this policy.]

## 10. If something goes wrong

If Client data we hold is lost, exposed or accessed by someone who should not
have it, we will tell the Client contact **within 24 hours** of finding out.
We will then send a written account of what happened and what we did about it.

## 11. Contact

[Name], [role], [email], [phone]
