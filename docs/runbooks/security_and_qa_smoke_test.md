# Smoke test: security and QA corrections

**Audience:** operators who install a build that holds these corrections on a
staging bastion.
**Severity if a step fails:** see each section. Do not go to production with a
failed step of a section marked *security*.
**Duration:** about 15 minutes for each section.

Every value below is an example: replace `srv01.contoso.com`, `jdoe` and the
UUIDs with yours.

## Automated prerequisites

```bash
just validate
```

Every test must pass. The steps below cover only what it cannot: real
services, a real browser and a real sandbox.

## 1. Pages and stopped services (*security*)

### 1.1 A link runs nothing in the page that creates an asset

1. Sign in as an administrator of assets.
2. Open `/assets/manage/new?asset_type=x'),alert(1),('`.

**Pass:** no dialog opens, and the type shown is SSH.

### 1.2 An asset name runs nothing in the page of a group

1. Create an asset named `L'actif de test`.
2. Open an asset group, then *Add asset*.
3. Type `l'act` in the search field.

**Pass:** the asset stays listed, the others are hidden, and the console of the
browser shows no error.

### 1.3 The buttons of the asset list still open their dialogs

On `/assets` and on `/sessions/my-requests`, press *Connect*, *Request*, *SFTP*
and *SQL access* where they are shown.

**Pass:** each dialog opens for the asset of its row. The copy buttons of a new
API key and of the MFA page copy the whole value.

### 1.4 A service stopped for good does not stop the bastion

On a staging bastion only.

1. Note the process of `vauban-mailer`, and kill it eleven times within an
   hour, each time after it was started again:
   `pkill -KILL -f vauban-mailer`.
2. Wait for one minute.

**Pass:** the log of the supervisor says `mailer has crashed too many times,
not respawning`. The supervisor, the web page and an open SSH session go on.
Restart Vauban to bring the service back.

**Fail:** the log shows a stop of every service. The supervisor signalled its
own process group.

## Related

- [Adversarial review](adversarial_review.md)
- [Linked restart](linked_restart_smoke_test.md)
