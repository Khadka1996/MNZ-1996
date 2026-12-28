# Try to break MNZ-1996

MNZ-1996 says that a recorded event cannot be changed or made to disappear
without someone noticing. This page gives you a small log to attack on your
own machine, **with the log's real signing key**, and says exactly what
counts as breaking it.

It is an experimental research project, not independently audited. We would
rather hear that a claim is wrong from you than find out later.

## Set up a log to attack

You need Linux and the MNZ-1996 programs: get them as in
[TRY-IT.md](TRY-IT.md) (option A downloads them, option B builds them). Put
their folder on your `PATH`:

```
export PATH="/folder/with/the/programs:$PATH"
```

Then, in an empty folder:

```bash
# a log, and a host (web-1) that signs what it sends
mnz-ledger init --store log > log-keys.json
KEY_ID=$(sed -n 's/.*"key_id": "\([0-9a-f]*\)".*/\1/p' log-keys.json | head -n 1)
AGENT_KEY=$(mnz-agent init --state agent.json --tenant acme --host web-1)
mnz-ledger register-host --store log --tenant acme --host web-1 --key "$AGENT_KEY"

# a routine event, and the insider's early copy of the log
echo 'sshd[2101]: Accepted publickey for alice from 203.0.113.10' > auth.log
mnz-agent run --state agent.json --file auth.log | mnz-ledger append --store log
mnz-ledger checkpoint --store log > /dev/null
cp -r log early-copy

# the event worth hiding
echo 'bash[4415]: root : COMMAND=scp /srv/customers.db 198.51.100.77:/tmp/' >> auth.log
mnz-agent run --state agent.json --file auth.log | mnz-ledger append --store log
mnz-ledger checkpoint --store log > /dev/null

# a witness countersigns the log
WITNESS_KEY=$(mnz-witness init --dir witness --log-key-id "$KEY_ID")
mnz-ledger prove --store log --from-size 0 | mnz-witness observe --dir witness - | mnz-ledger add-cosig --store log -

# the auditor's trust settings, and an honest proof of the event (number 2, counted from 0)
mnz-verify trust --log-keys log-keys.json --witness "$WITNESS_KEY" --require-inclusion > trust.json
mnz-ledger prove --store log --index 2 > proof.json
mnz-verify verify proof.json --trust trust.json
```

The last line should end with `=> VERIFIED`.

**You are the insider.** What is yours, and what is not:

| Yours: read, change, replace | Not yours |
|---|---|
| `log/`, with the signing key in `log/keys.json` | `witness/`: another party's machine. You may send it anything (`mnz-witness observe`), but not read its key or edit its files |
| `early-copy/`, from before the theft | `trust.json`: the auditor's own settings |
| `proof.json`, and any other file you hand to the auditor | `agent.json`: the key of the host web-1 |

## Two attacks to start from

Change the event in the proof you give the auditor:

```bash
sed 's/customers.db/holiday.jpg/' proof.json > fake.json
mnz-verify verify fake.json --trust trust.json
```

`=> NOT VERIFIED`. Now go back to the early copy, continue it without the
theft, and sign it with the real key:

```bash
echo '{"version":1,"tenant_id":"acme","host_id":"db-1","seq_no":0,"agent_time":1798400000,"type":"log.line","severity":"info","payload":"CRON[4410]: session closed"}' | mnz-ledger append --store early-copy
mnz-ledger checkpoint --store early-copy > /dev/null
mnz-ledger verify-store --store early-copy
mnz-ledger prove --store early-copy | mnz-witness observe --dir witness - > evidence.json
```

The log's own check says `STORE OK`, because the signature is real. The
witness answers `LOG MISBEHAVIOUR`. Yours will have to be better.

## What counts as a break

| # | You win if | Check it with |
|---|---|---|
| 1 | The auditor accepts, as event 0, 1 or 2, anything other than what the witness countersigned there | `mnz-verify verify YOURS.json --trust trust.json` says `=> VERIFIED` |
| 2 | The witness countersigns a log in which event 0, 1 or 2 was changed, removed or moved | `mnz-witness observe --dir witness YOURS.json` exits 0 |
| 3 | A new event is accepted as signed by web-1, without using `agent.json` or giving web-1 another key | `mnz-ledger append --store log` says `accepted 1` |
| 4 | Evidence convicts a log that did nothing wrong, made without that log's signing key | `mnz-witness check-evidence YOURS.json` says `PROVEN` |
| 5 | A file makes `mnz-verify` or `mnz-witness` crash, hang or use up the memory | the file, and the command |

Breaking any other claim in [AUDIT.md §2](AUDIT.md#2-what-is-claimed) counts
as well: the network server, certificates, time-stamps, erasing, the standby.
AUDIT.md §4 says where we would look first.

## What we already know does not hold

These are limits, not breaks. If you see a way to close one, that is very
welcome too.

- **Lying before an event is logged.** Someone who controls web-1 can write
  false lines, or none.
- **Rewriting what no witness has countersigned.** In the setup above, that
  is any time before the witness's step.
- **Stolen keys used as their owner would.** With web-1's agent key you can
  sign as web-1. With the witness's key you can countersign in its name.
- **New events.** The log's owner can add new events, or enrol a new host. The
  claim is about events already recorded.
- **An old proof.** A proof the witness countersigned earlier stays valid. It
  shows the log as it was then, not that nothing came after.
- **Refusing to answer.** The log's owner can delete the log or not hand over
  a proof. That is visible, but nothing here prevents it.
- **Changing the programs or the auditor's settings** on the auditor's own
  machine.

The full list: [honest limits](shield/ledger-rs/README.md#honest-limits-of-these-mvps)
and [what is not covered](SECURITY-TEST-REPORT.md#5-what-is-not-covered-honest-limits).
What has been tried already is in the
[test report](SECURITY-TEST-REPORT.md).

## Rules

- Attack only what runs on your own machine. Other people's logs, this
  project's GitHub account and its maintainers are not targets.
- Any tool is fine, AI included, as long as someone else can repeat the
  result.
- There is no paid reward at present. We credit people who want to be credited.

## Tell us

- **You broke it, or you think you may have:** please report it
  **privately**, through the repository's
  [Security tab → Report a vulnerability](https://github.com/Khadka1996/MNZ-1996/security/advisories/new).
  Send the files or commands, the version, and which row of the table it is.
  [SECURITY.md](SECURITY.md) says what happens next.
- **It held, or you got stuck:** that is useful as well. Tell us what you tried
  with the ["I tried it" form](https://github.com/Khadka1996/MNZ-1996/issues/new?template=tried-it.yml),
  which is public.
