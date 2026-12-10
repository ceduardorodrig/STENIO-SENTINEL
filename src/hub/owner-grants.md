# Signed owner grants: owner steps

Today a terminal counts as "the owner", and an agent can fake a terminal. A grant is one owner act
that you sign yourself, on your phone or with a security key. Nothing changes until you do the
steps below. Agents never type, receive or store your key, passphrase, PIN or fingerprint.

## What it protects, and what it does not

It stops an agent that follows the engine, and the forced-terminal trick of 2026-11-28. It does
NOT stop a hostile agent that can become root on the machine that checks the signature: it can
replace the signer file or the program. Until that machine is one agents cannot administer, call
it "signed, verifier not isolated".

## Set up (once, about 10 minutes)

All steps are yours. The signer file lives on the ledger server
(`/etc/stenio-hub/owner-signers.toml`); a machine that checks gate or release grants needs the
same entries in `/etc/stenio/owner-signers.toml`. Both files and their folders must belong to root
and be writable by root only.

1. Choose how you sign. Either is enough to start; two are better (one is the spare).
   - Phone key (works today): on the PHONE, `ssh-keygen -t ed25519 -f stenio-owner`, with a
     passphrase. Only the line in `stenio-owner.pub` leaves the phone.
   - Passkey: needs the approval page (step 2) published with HTTPS inside your private network.
2. Create the file as root on the server. Passkey part and notices are optional:

        enforce = false

        [webauthn]
        rp_id = "SERVER.EXAMPLE.ts.net"
        origin = "https://SERVER.EXAMPLE.ts.net:PORT"

        [notify]
        url = "https://NTFY-SERVER/YOUR-TOPIC"
        token_file = "/etc/stenio-hub/ntfy.token"

        [[signer]]
        name = "phone-key"
        kind = "ssh"
        public_key = "ssh-ed25519 AAAA... owner"

3. For a passkey: open `https://SERVER.EXAMPLE.ts.net:PORT/enroll` on the phone, press the button,
   and add the printed entry to the file as root.
4. Run `stenio-hub-owner grant signers` on the server. Compare each fingerprint with what your phone showed (SSH:
   `ssh-keygen -lf stenio-owner.pub`).
5. Approve one test grant of each kind, away from home. Ask an agent to request them.
6. When all worked, change to `enforce = true`. From then on a terminal is no longer enough.

## Day to day

- An agent asks. You get a notice, or the agent tells you the grant id.
- From your workstation the same commands run against the served ledger
  (`stenio hub grant show ID --out -`, `stenio hub grant submit ...`); no shell on the ledger host
  is needed. The key stays on the phone or security device.
- Passkey: open the link, READ the first line, approve with your fingerprint.
- Phone key, on the phone (`SERVER` is the ledger server; `stenio-hub-owner` is the command you
  already use there; use a new, empty folder):

        ssh SERVER stenio-hub-owner grant show ID --out - > grant
        less grant        (READ it: act, parameters, reason)
        ssh-keygen -Y sign -f ~/stenio-owner -n grant@stenio grant
        ssh SERVER stenio-hub-owner grant submit ID --signature - < grant.sig

- To refuse, do nothing: the request expires after 30 minutes.
- A "grant used" notice you did not expect: revoke the signer (`revoked = true`) and run
  `stenio hub audit`.
- Retire a signer with `revoked = true`; keep its entry, or `hub audit` can no longer verify what
  it signed.

## Lost phone, or going back

- Use the spare signer, or add a new one as root.
- To stop requiring grants, set `enforce = false` as root. Deleting the file does NOT turn the
  requirement off: owner acts are then refused.

## For agents

    stenio hub grant request --worker <id> --act quota.override --account <a> --for 4h --reason <why>
    stenio hub grant request --worker <id> --act question.answer --question <n> --answer <text> --reason <why>
    stenio hub grant request --worker <id> --act question.dismiss --question <n> --reason <why>
    stenio hub grant request --worker <id> --act row.reset_attempts --row <ID> --reason <why>
    stenio hub grant request --worker <id> --act gate.override --rule GATE-... --match <text> --for 30m --reason <why>
    stenio hub grant request --worker <id> --act gate.session --rule GATE-... --session <id> --match <text> --for 30m --reason <why>
    stenio hub grant request --worker <id> --act backlog.adopt --queue GB --path <root> --reason <why>
    stenio hub grant request --worker <id> --act backlog.close_unverified --row <ID> --reason <why>
    stenio hub grant request --worker <id> --act dispatch.resume --reason <why>
    stenio hub grant request --worker <id> --act release.without_lease --release <name> --tag <tag> --commit <sha> --reason <why>
    stenio hub grant request --worker <id> --batch <file.json> [--reason <why>]
    stenio hub grant status [<grant id>]
    stenio hub grant install <grant id>           (an approved gate.override, on its host)
    stenio release-engine ... --without-lease --grant <grant id>

`grants_off` means the owner enrolled nobody: use the old owner line of the operator guide. A
request is not a permission. Never ask for the key, and never sign for the owner.
