# A log made by v0.1.1

The upgrade test (`a_log_made_by_v0_1_1_is_read_and_extended` in
`tests/failure_cases.rs`) opens these files with the current build. They
were made on 2026-12-27 by the programs of the v0.1.1 release (commit
4271d4b, checked against its SHA256SUMS), and must not be changed: a later
version has to read them as they are.

- `store/`: a log with one host (`acme/web-1`), three of its log lines (and the agent's own key events), a log
  key rotation after checkpoint 2, and checkpoints 1 to 3, each
  countersigned.
- `witness/`: the witness that countersigned them and followed the rotation.
- `agent.json`: the host's agent. The file it read (`auth.log`) is not kept:
  a copy would be a new file to the agent, which reads it from the start.

The keys here were made for this test and are published on purpose. They
protect nothing.

How they were made (`B` is the folder holding the release programs):

```bash
KID=$("$B/mnz-ledger" init --store store | python3 -c 'import sys,json;print(json.load(sys.stdin)["key_id"])')
APK=$("$B/mnz-agent" init --state agent.json --tenant acme --host web-1)
"$B/mnz-ledger" register-host --store store --tenant acme --host web-1 --key "$APK"
"$B/mnz-witness" init --dir witness --log-key-id "$KID"
ship() {
  printf '%s\n' "$@" >> auth.log
  "$B/mnz-agent" run --state agent.json --file auth.log --epoch-events 2 \
    | "$B/mnz-ledger" append --store store --require-auth
  "$B/mnz-ledger" checkpoint --store store
  sz=$("$B/mnz-witness" size --dir witness)
  "$B/mnz-ledger" prove --store store --from-size "$sz" \
    | "$B/mnz-witness" observe --dir witness - \
    | "$B/mnz-ledger" add-cosig --store store -
}
ship "Accepted publickey for alice from 192.0.2.10" "sudo: alice : COMMAND=/usr/bin/systemctl restart nginx"
"$B/mnz-ledger" rotate-key --store store
ship "Accepted publickey for bob from 192.0.2.11"
rm -f store/lock witness/lock
```
