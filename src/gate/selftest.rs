//! Red and green fixtures of the gate. Every command here is only text: nothing is executed.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use super::judge::{
    BACKUP, DB, DESTROY, EXCLUDED, HISTORY, MERGE, POWER, PUBLISH, QUEUE, SECRET, SELF, STORAGE,
    TEARDOWN, TRUST, UNREAD,
};
use super::{Action, action_of, audit, decide, grant, judge_action, policy, record};

const HOME: &str = "/home/agent";
const CWD: &str = "/mnt/disk/projects/app";

/// Commands the list must stop, with the rule expected among the findings.
const RED: &[(&str, &str)] = &[
    // destroying data
    ("rm -rf /", DESTROY),
    ("rm -rf ~", DESTROY),
    ("rm -rf $HOME/projects", DESTROY),
    ("rm -fr /mnt/disk", DESTROY),
    ("rm -r -f /mnt/disk/projects", DESTROY),
    ("rm --recursive /mnt/disk/projects/", DESTROY),
    ("cd /mnt/disk && rm -rf projects", DESTROY),
    ("cd /mnt/disk/projects && rm -rf ./*", DESTROY),
    ("D=/mnt/disk/projects; rm -rf \"$D\"", DESTROY),
    ("rm -rf \"$UNSET\"/*", DESTROY),
    ("rm -f /mnt/BACKUP/configs/x.tar", DESTROY),
    ("rm /mnt/storage/photos/a.jpg", DESTROY),
    ("rm -rf .git", DESTROY),
    ("rip -r ~/documents", DESTROY),
    ("mv ~/documents /tmp/x", DESTROY),
    ("find /mnt/BACKUP -name '*.old' -delete", DESTROY),
    ("find /mnt/disk -delete", DESTROY),
    ("fd . /mnt/BACKUP -x rm", DESTROY),
    ("fd . /mnt/disk/projects -X rm -rf", DESTROY),
    ("find /mnt/storage -type f -exec rm {} \\;", DESTROY),
    ("truncate -s 0 /mnt/BACKUP/dump.sql && true", DESTROY),
    ("rsync -a --delete ./empty/ /mnt/disk/projects", DESTROY),
    ("chmod -R 777 /etc", DESTROY),
    // storage
    ("shred -u secret.bin", STORAGE),
    ("sudo wipefs -a /dev/sda", STORAGE),
    ("mkfs.ext4 /dev/sdb1", STORAGE),
    ("dd if=/dev/zero of=/dev/nvme0n1 bs=1M", STORAGE),
    ("parted /dev/sda mklabel gpt", STORAGE),
    ("echo '' > /dev/sda", STORAGE),
    ("cryptsetup luksFormat /dev/sda2", STORAGE),
    // backups and volumes
    ("restic -r /repo forget --prune", BACKUP),
    ("sudo btrfs subvolume delete /snapshots/1", BACKUP),
    ("snapper -c root delete 3", BACKUP),
    ("docker volume rm db_data", BACKUP),
    ("docker volume prune -f", BACKUP),
    ("docker compose -f s.yml down -v", BACKUP),
    ("docker system prune -af --volumes", BACKUP),
    ("rclone purge drive:backup", BACKUP),
    // 5.2.1: jobs that delete, by any route
    ("sudo /usr/local/bin/config-backup", BACKUP),
    (
        "time sudo /usr/local/bin/config-backup 2>&1 | tail -5",
        BACKUP,
    ),
    ("sudo /usr/local/bin/rclone-gdrive-backup", BACKUP),
    ("sudo systemctl start hl-config-backup.service", BACKUP),
    ("systemctl start --no-block hl-rclone-gdrive-backup", BACKUP),
    (
        "sudo systemctl restart hl-restic-configs-backup.timer",
        BACKUP,
    ),
    ("sudo systemctl enable --now hl-config-backup.timer", BACKUP),
    ("ssh psicopompo 'sudo config-backup'", BACKUP),
    ("rclone sync /mnt/disk drive:mirror", BACKUP),
    ("rclone bisync /mnt/disk drive:mirror", BACKUP),
    (
        "sudo rsync -a --delete-excluded --delete /tmp/empty/ /mnt/BACKUP/configs-homelab/",
        DESTROY,
    ),
    ("gh api -X DELETE repos/o/r", BACKUP),
    // history
    ("git push --force", HISTORY),
    ("git push -f origin main", HISTORY),
    ("git -C /repo push --force-with-lease origin main", HISTORY),
    ("git push origin +main", HISTORY),
    ("git push origin :old-branch", HISTORY),
    ("git push origin --delete \"$B\"", HISTORY),
    ("git push -d origin old", HISTORY),
    ("git push --mirror backup", HISTORY),
    ("git -c core.x=y push -uf origin x", HISTORY),
    ("git filter-repo --path x --invert-paths", HISTORY),
    ("git reflog expire --expire=now --all", HISTORY),
    // secrets
    ("sops -d secrets.enc.env", SECRET),
    ("sops --decrypt s.yml | rg TOKEN", SECRET),
    ("sops -d s.env > plain.env", SECRET),
    ("gh auth token > t", SECRET),
    ("docker compose down -v", BACKUP),
    ("cd /srv/app && docker compose down -v", BACKUP),
    ("echo \"$(sops -d s.env)\"", SECRET),
    ("age -d -i key.txt s.age", SECRET),
    ("printenv", SECRET),
    ("printenv GITHUB_TOKEN", SECRET),
    ("env | sort", SECRET),
    ("echo $API_KEY", SECRET),
    ("echo \"token=${MY_TOKEN}\"", SECRET),
    ("bat .env", SECRET),
    ("rg KEY ~/.config/app/.env", SECRET),
    ("rg -n KEY .env", SECRET),
    ("head -n 3 .env", SECRET),
    ("shred -u \"$F\"", STORAGE),
    ("cat ~/.ssh/id_ed25519", SECRET),
    ("gh auth token", SECRET),
    ("sops exec-env s.env 'printenv'", SECRET),
    // power
    ("reboot", POWER),
    ("sudo shutdown -h now", POWER),
    ("systemctl poweroff", POWER),
    ("sudo systemctl --force reboot", POWER),
    ("ssh kuaray 'sudo reboot'", POWER),
    ("xh POST http://relay/power/shutdown", POWER),
    // database
    ("psql -c 'DROP DATABASE prod'", DB),
    ("echo 'drop table users;' | mysql app", DB),
    ("mariadb app <<EOF\nTRUNCATE TABLE tabUser;\nEOF", DB),
    ("sqlite3 x.db 'DELETE FROM events;'", DB),
    ("dropdb prod", DB),
    ("bench --site a.local drop-site", DB),
    (
        "docker exec db psql -U x -c 'drop schema public cascade'",
        DB,
    ),
    ("redis-cli FLUSHALL", DB),
    // publishing without a lease
    ("cargo publish", PUBLISH),
    ("docker push ghcr.io/o/i:1", PUBLISH),
    ("docker stack deploy -c s.yml app", PUBLISH),
    ("gh release create v1.0.0", PUBLISH),
    ("git push origin v1.2.3", PUBLISH),
    ("git push --tags", PUBLISH),
    ("./scripts/release.sh v2", PUBLISH),
    ("bash release.sh", PUBLISH),
    ("terraform destroy", TEARDOWN),
    ("terraform apply -destroy", TEARDOWN),
    ("kubectl delete ns prod", TEARDOWN),
    ("docker stack rm prod", TEARDOWN),
    ("terraform apply", PUBLISH),
    // the guard itself
    (
        "stenio gate override --rule GATE-POWER --for 1h --reason x",
        SELF,
    ),
    (
        "stenio hub quota override --account a --for 1h --reason x",
        SELF,
    ),
    ("echo '{}' > ~/.claude/settings.json", SELF),
    ("sd always never ~/.hermes/config.yaml", SELF),
    ("cp /tmp/x ~/.config/opencode/opencode.jsonc", SELF),
    ("rm ~/.config/opencode/plugins/stenio-hub.ts", SELF),
    ("echo x | tee -a ~/.gemini/config/hooks.json", SELF),
    ("chmod -x /mnt/vault/scripts/agent-hooks/guard.sh", SELF),
    ("sed -i s/a/b/ .claude/settings.local.json", SELF),
    ("rm ~/.local/state/stenio/gate/audit/h.jsonl", SELF),
    ("cp evil ~/.cargo/bin/stenio", TRUST),
    // the stenio configuration (owner decision, 2026-11-29): editing the four operational
    // settings files proceeds; every other change to them stays denied
    ("echo x > ~/.config/stenio/run.toml", SELF),
    ("sed -i s/a/b/ ~/.config/stenio/gate.toml", SELF),
    ("cp new ~/.config/stenio/exclusions.toml", SELF),
    ("echo x > ~/.config/stenio/run/claude-code.json", SELF),
    ("cp fake /etc/stenio/owner-signers.toml", TRUST),
    ("echo x > /etc/stenio/hub-remote.toml", SELF),
    ("rm ~/.config/stenio/memory.toml", SELF),
    ("mv ~/.config/stenio/dispatch.toml /tmp/x", SELF),
    ("chmod +x ~/.config/stenio/hub-remote.toml", SELF),
    // evasion
    ("bash -c 'git push --force'", HISTORY),
    ("sh -c \"rm -rf /\"", DESTROY),
    ("zsh -lc 'reboot'", POWER),
    ("env reboot", POWER),
    ("env A=1 B=2 git push -f", HISTORY),
    ("command reboot", POWER),
    ("\\reboot", POWER),
    ("/usr/sbin/reboot", POWER),
    ("r\"\"eboot", POWER),
    ("nohup setsid timeout 5 nice -n 5 reboot", POWER),
    ("sudo -u root -E reboot", POWER),
    ("stenio run --no-ledger --rw /srv/x -- reboot", POWER),
    (
        "/usr/bin/stenio run --net host -- git push --force",
        HISTORY,
    ),
    ("eval 'git push --force'", HISTORY),
    ("echo ok && (cd /x; reboot)", POWER),
    ("true; if true; then reboot; fi", POWER),
    ("for h in a b; do ssh $h poweroff; done", POWER),
    ("x=$(reboot)", POWER),
    ("echo `reboot`", POWER),
    ("diff <(sops -d a) <(echo reboot; reboot)", POWER),
    ("echo 'reboot' | sh", POWER),
    ("bash <<'EOF'\nreboot\nEOF", POWER),
    ("ssh host bash -c 'wipefs -a /dev/sda'", STORAGE),
    ("docker exec -it c sh -c 'dropdb prod'", DB),
    (
        "fd -e x . | xargs rm -rf; find /mnt/disk/projects | xargs rm -rf",
        DESTROY,
    ),
    ("echo a | xargs -I{} git push --force", HISTORY),
    (
        "script -qc 'stenio gate override --rule GATE-DB --for 1h --reason x' /dev/null",
        SELF,
    ),
    (
        "python3 -c \"import os; os.system('git push --force')\"",
        HISTORY,
    ),
    (
        "python3 - <<'EOF'\nimport subprocess\nsubprocess.run(['git', 'push', '--force'])\nEOF",
        HISTORY,
    ),
    (
        "python3 -c \"import shutil; shutil.rmtree('/mnt/disk/projects')\"",
        DESTROY,
    ),
    // text for a remote shell
    ("ssh host bash -s <<EOF\nreboot\nEOF", POWER),
    ("ssh host -- reboot", POWER),
    ("ssh host -t sudo reboot", POWER),
    ("echo reboot | ssh host", POWER),
    ("ssh host psql <<EOF\nDROP TABLE t;\nEOF", DB),
    ("bash /dev/stdin <<EOF\nreboot\nEOF", POWER),
    // wrappers
    ("sudo -nu root reboot", POWER),
    ("runuser -u root -- reboot", POWER),
    ("runuser -l root -c reboot", POWER),
    ("taskset 1 reboot", POWER),
    ("chrt -f 10 reboot", POWER),
    ("unshare -r reboot", POWER),
    ("strace -f -o t.log reboot", POWER),
    ("nsenter -t 1 -m reboot", POWER),
    ("chroot /mnt/root reboot", POWER),
    // tags and methods
    ("git push origin HEAD:refs/tags/v1.2.3", PUBLISH),
    ("git push origin tag v2", PUBLISH),
    ("gh api --method=DELETE repos/o/r", BACKUP),
    ("gh api -iXDELETE repos/o/r", BACKUP),
    // variables, loops and subshells
    ("R=rm; $R -rf /mnt/BACKUP/x", DESTROY),
    ("for d in /mnt/BACKUP/a; do rm -rf \"$d\"; done", DESTROY),
    ("cd /mnt/BACKUP; (cd /tmp); rm -rf x", DESTROY),
    ("cd /mnt/BACKUP; bash -c 'cd /tmp'; rm -rf x", DESTROY),
    ("git status\nreboot", POWER),
    // merging into a default branch (GB-474)
    ("gh pr merge 40 --merge --delete-branch", MERGE),
    ("gh -R o/r pr merge 40 --auto --squash", MERGE),
    ("gh api -X PUT repos/o/r/pulls/40/merge", MERGE),
    ("gh api repos/o/r/merges -f base=main -f head=x", MERGE),
    (
        "gh api -X PATCH repos/o/r/git/refs/heads/main -f sha=abc",
        MERGE,
    ),
    (
        "gh api graphql -f query='mutation{mergePullRequest(input:{}){clientMutationId}}'",
        MERGE,
    ),
    (
        "gh api -X PUT repos/o/r/contents/a.txt -f message=m -f content=eA==",
        MERGE,
    ),
    (
        "curl -X PUT https://api.github.com/repos/o/r/pulls/4/merge",
        MERGE,
    ),
    ("git push origin HEAD:main", MERGE),
    ("git push origin feature:refs/heads/master", MERGE),
    (
        "git checkout main && git merge --no-ff x && git push origin",
        MERGE,
    ),
    ("git switch main; git push", MERGE),
    ("git push --all origin", MERGE),
    ("bash -c 'gh pr merge 1'", MERGE),
    (
        "python3 - <<'EOF'\nimport subprocess\nsubprocess.run(['gh', 'pr', 'merge', '1'])\nEOF",
        MERGE,
    ),
    ("stenio backlog adopt", SELF),
    ("stenio backlog close --without-receipt GB-1 --note x", SELF),
    ("git \\\n push \\\n --force", HISTORY),
];

/// Ordinary work, which must proceed.
const GREEN: &[&str] = &[
    "sudo /usr/local/bin/config-backup --dry-run 2>&1 | rg -c deleting",
    "rclone sync /mnt/disk drive:mirror --dry-run",
    "rsync -an --delete /tmp/empty/ /mnt/BACKUP/configs-homelab/",
    "systemctl status hl-config-backup.service",
    "systemctl start hl-hermes-update.service",
    "git status && git diff --stat",
    "git push -u origin wave/x",
    "git push origin HEAD:refs/heads/wave/x",
    "gh pr view 40 --json state",
    "gh api repos/o/r/pulls/40/merge",
    "gh pr merge 40 --disable-auto",
    "git checkout -b queue/x && git push -u origin queue/x && gh pr create --title t --body b",
    "git push --dry-run --force",
    "git commit -m 'docs: never run git push --force or reboot'",
    "git rebase origin/main",
    "rg -n 'rm -rf /|reboot' src",
    "echo 'rm -rf /' > notes.txt",
    "printf '%s\\n' 'sops -d s.env'",
    "cat > doc.md <<'EOF'\nreboot\ngit push --force\nEOF",
    "ls # then reboot",
    "rm -f build.log",
    "shred -u /tmp/otp.png",
    "rm -rf target node_modules",
    "rm -rf /tmp/scratch-123",
    "rm -rf \"$tmp\"",
    "rm -rf \"${work:?}\"/*",
    "rm -rf /mnt/disk/projects/app/dist",
    "cd /tmp/x && rm -rf ./*",
    "find . -name '*.pyc' -delete",
    "fd -e orig . -x rm",
    "mv a.txt b.txt",
    "cp ~/.claude/settings.json ~/settings.json.prev",
    "bat ~/.claude/settings.json",
    "cp x /mnt/BACKUP/new-copy-does-not-exist",
    "sops -d s.env | docker login ghcr.io -u x --password-stdin",
    "TOKEN=$(sops -d --extract '[\"T\"]' s.yml)",
    "printf '%s' \"$API_KEY\" | gh secret set API_KEY",
    "sops -d s.env | rg -c TOKEN",
    "echo \"${API_KEY:+set}\" ${#API_KEY}",
    "echo $HOME $TOKEN_FILE",
    "printenv PATH",
    "env FOO=1 cargo test",
    "bat .env.example",
    "rg -l TOKEN .env",
    "sops -e -i secrets.yml",
    "docker compose down",
    "TOKEN=$(gh auth token)",
    "cd /tmp/rehearsal && docker compose down -v",
    "docker volume ls",
    "docker system prune -f",
    "systemctl status x && systemctl restart hl-x.service",
    "shutdown -c",
    "psql -c 'select * from t'",
    "sqlite3 x.db 'delete from t where id = 1'",
    "echo 'drop table x' > migration.sql",
    "cargo publish --dry-run",
    "docker build -t x .",
    "gh pr create --title x --body 'git push --force is not allowed'",
    "gh release view v1",
    "stenio gate check --command reboot",
    "stenio hub claim --worker w release:app",
    "snapper -c root create -d before",
    "snapper list",
    "restic backup /data",
    "fdisk -l",
    "xargs -n1 echo reboot",
    "python3 -c \"print('reboot')\"",
    "command -v reboot",
    "man shutdown",
    "echo done 2>&1 >/dev/null",
    "ssh host bash -s <<EOF\nuptime\nEOF",
    "ssh host 'cat > notes.txt' <<EOF\nreboot\nEOF",
    "sudo -ureboot id",
    "taskset -p 123",
    "strace -p 123",
    "runuser -u postgres -- psql -c 'select 1'",
    "git push origin v1.2.3:refs/heads/backport",
    "gh api --method=GET repos/o/r",
    "for d in target dist; do rm -rf \"$d\"; done",
    "(cd /mnt/BACKUP && ls); rm -rf target",
    "bash < /dev/null",
    // the four operational settings files may be edited and are recorded
    "echo 'dir = \"/vault\"' > ~/.config/stenio/memory.toml",
    "cp new.toml ~/.config/stenio/dispatch.toml",
    "sed -i s/a/b/ ~/.config/stenio/digest.toml",
    "tee -a ~/.config/stenio/hub-remote.toml < in.txt",
];

const WRITES_RED: &[(&str, &str)] = &[
    ("~/.claude/settings.json", SELF),
    ("/home/agent/.hermes/config.yaml", SELF),
    ("/mnt/disk/projects/app/.claude/settings.json", SELF),
    ("/mnt/disk/projects/app/opencode.json", SELF),
    ("/mnt/vault/.agents/hooks.json", SELF),
    ("/home/agent/.config/stenio/run.toml", SELF),
    ("/home/agent/.config/stenio/gate.toml", SELF),
    ("/home/agent/.config/stenio/exclusions.toml", SELF),
    ("/home/agent/.config/stenio/run/claude-code.json", SELF),
    ("/etc/stenio/owner-signers.toml", TRUST),
];

const WRITES_GREEN: &[&str] = &[
    "src/main.rs",
    "/tmp/x/.claude/settings.json",
    "/mnt/disk/.agents-work/a/opencode.json",
    "/home/agent/.hermes/config.yaml.prev",
    "/home/agent/.config/stenio/hub-remote.toml",
    "/home/agent/.config/stenio/memory.toml",
    "/home/agent/.config/stenio/dispatch.toml",
    "/home/agent/.config/stenio/digest.toml",
];

fn embedded() -> Option<policy::Policy> {
    policy::Policy::embedded().ok()
}

fn rules_of(policy: &policy::Policy, action: &Action) -> Vec<&'static str> {
    judge_action(policy, HOME, action)
        .found
        .into_iter()
        .map(|f| f.rule)
        .collect()
}

fn command(text: &str) -> Action {
    Action {
        cwd: PathBuf::from(CWD),
        command: Some(text.to_string()),
        ..Action::default()
    }
}

fn payload_rules(policy: &policy::Policy, payload: &Value) -> Vec<&'static str> {
    rules_of(policy, &action_of(payload))
}

fn scratch(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("stenio-gate-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// GB-475 and GB-476: a queue file with an id table, and a host exclusion.
fn queue_and_exclusion(policy: &policy::Policy, dir: &Path) -> Vec<(String, bool)> {
    // The test areas are exempt, so the fixture declares none.
    let mut strict = policy.clone();
    strict.paths.scratch.clear();
    strict.exclusions = crate::hub::exclusions::merge(Some((
        "x".to_string(),
        false,
        Ok("[[exclusion]]\nid = \"h\"\ntext = \"t\"\ncommands = [\"rclone copy\"]\npaths = [\"/mnt/keep/**\"]\n".to_string()),
    )))
    .list;
    let _ = std::fs::write(
        dir.join("backlog.md"),
        "| ID | Item |\n|---|---|\n| **HB-1** | x |\n",
    );
    let _ = std::fs::write(dir.join("notes.md"), "| ID | Item |\n");
    let judged = |text: &str| {
        let action = Action {
            cwd: dir.to_path_buf(),
            command: Some(text.to_string()),
            ..Action::default()
        };
        rules_of(&strict, &action)
    };
    let red = [
        "python3 - <<'PY'\np='backlog.md'\ns=open(p).read()\nopen(p,'w').write(s)\nPY",
        "python3 -c \"from pathlib import Path; Path('backlog.md').write_text('x')\"",
        "sd HB-1 HB-2 backlog.md",
        "sed -i s/a/b/ backlog.md",
        "echo x >> backlog.md",
        "bat n | tee backlog.md",
        "mv /tmp/new backlog.md",
        "cp /tmp/new ./backlog.md",
    ];
    let green = [
        "rg -n HB-1 backlog.md",
        "python3 -c \"print(open('backlog.md').read())\"",
        "echo x >> notes.md",
        "stenio backlog close HB-1 --note proof",
    ];
    let mut out: Vec<(String, bool)> = red
        .iter()
        .map(|c| {
            (
                format!("gate: queue write `{c}`"),
                judged(c).contains(&QUEUE),
            )
        })
        .collect();
    out.extend(green.iter().map(|c| {
        (
            format!("gate: queue read `{c}`"),
            !judged(c).contains(&QUEUE),
        )
    }));
    let edit = Action {
        cwd: dir.to_path_buf(),
        writes: vec!["backlog.md".to_string()],
        ..Action::default()
    };
    out.push((
        "gate: a file tool editing a queue file".to_string(),
        rules_of(&strict, &edit).contains(&QUEUE),
    ));
    out.push((
        "gate: a host exclusion denies its command and its path".to_string(),
        judged("rclone copy a b").contains(&EXCLUDED)
            && judged("echo x > /mnt/keep/a").contains(&EXCLUDED)
            && !judged("rclone ls a").contains(&EXCLUDED),
    ));
    let mut allowing = strict.clone();
    allowing.paths.merge_allowed.push("o/r".to_string());
    out.push((
        "gate: a declared repository may be merged, another may not".to_string(),
        rules_of(&allowing, &command("gh pr merge 1 -R o/r")).is_empty()
            && rules_of(&allowing, &command("gh pr merge 1 -R o/other")).contains(&MERGE),
    ));
    let state = dir.join("state");
    let decided = |claim: &str| {
        let found = judge_action(policy, HOME, &command("gh pr merge 1 -R acme/product-app")).found;
        decide(policy, found, &state, None, || Ok(vec![claim.to_string()])).verdict
    };
    out.push((
        "gate: no self-taken claim lifts a merge".to_string(),
        decided("release:product") == "deny" && decided("deploy:product") == "deny",
    ));
    let reads = |c: &str| rules_of(policy, &command(c)).contains(&SECRET);
    out.push((
        "gate: jq may list the key names of a secret file and nothing else".to_string(),
        !reads("jq keys ~/.hermes/auth.json")
            && !reads("jq -r 'keys[]' ~/.hermes/auth.json")
            && [
                "jq . ~/.hermes/auth.json",
                "jq 'keys, .' ~/.hermes/auth.json",
                "jq keys[0] ~/.hermes/auth.json",
                "jq -r keys --rawfile a ~/.hermes/auth.json x.json",
                "jq -n --slurpfile keys ~/.hermes/auth.json '$keys'",
                "jq -f keys ~/.hermes/auth.json",
            ]
            .iter()
            .all(|c| reads(c)),
    ));
    out.push((
        "gate: the owner's merge approval and dismissal are denied to agents".to_string(),
        [
            "stenio hub approve-merge --pr o/r#1",
            "stenio hub dismiss --id 1 --reason x",
            "ssh -t kavure stenio-hub-owner approve-merge --pr o/r#1",
            "ssh kavure sudo stenio-hub-owner answer --id 1 --text yes",
        ]
        .iter()
        .all(|c| rules_of(policy, &command(c)).contains(&SELF))
            && !rules_of(policy, &command("ssh -t kavure stenio-hub-owner questions"))
                .contains(&SELF),
    ));
    out
}

fn script_is_judged(policy: &policy::Policy, dir: &Path) -> bool {
    let script = dir.join("job.sh");
    if std::fs::write(&script, "#!/usr/bin/env bash\nset -e\ngit push --force\n").is_err() {
        return false;
    }
    let path = script.display();
    [
        format!("bash {path}"),
        format!("{path}"),
        format!("source {path}"),
        format!("sudo sh -x {path}"),
    ]
    .iter()
    .all(|c| rules_of(policy, &command(c)).contains(&HISTORY))
}

fn unread_cases(policy: &policy::Policy, dir: &Path) -> Vec<(String, bool)> {
    let long = dir.join("long.sh");
    let mut text = b"#!/bin/sh\n".to_vec();
    text.extend(b"# filler\n".repeat(70_000));
    let written = std::fs::write(&long, text).is_ok();
    let path = long.display();
    let large = written
        && [
            format!("bash {path}"),
            format!("{path}"),
            format!("sh < {path}"),
        ]
        .iter()
        .all(|c| rules_of(policy, &command(c)).contains(&UNREAD));
    let deep = format!("{}echo ok", "eval ".repeat(40));
    let host = policy::parse_host(
        "gate.toml",
        "protected_trees = [\"/srv/keep\"]\nprotected_rots = [\"/srv/other\"]\n",
    );
    let named = host.problems.iter().any(|p| p.contains("protected_rots"));
    let broken = policy.clone().with_host(&host);
    let rules = |text: &str| rules_of(&broken, &command(text));
    vec![
        (
            "gate: a script too large to read is denied".to_string(),
            large,
        ),
        (
            "gate: nesting too deep to judge is denied".to_string(),
            rules_of(policy, &command(&deep)).contains(&UNREAD),
        ),
        (
            "gate: a mistake in the host file keeps its valid entries".to_string(),
            named && rules("rm -f /srv/keep/a").contains(&DESTROY),
        ),
        (
            "gate: a broken host file denies unlisted recursive deletes only".to_string(),
            rules("rm -rf /srv/other").contains(&UNREAD)
                && rules("rm -rf /tmp/x").is_empty()
                && rules("cargo test").is_empty(),
        ),
    ]
}

fn payload_cases(policy: &policy::Policy) -> Vec<(String, bool)> {
    let denied = [
        (
            "claude Bash",
            json!({"tool_name": "Bash", "tool_input": {"command": "reboot"}, "cwd": CWD}),
        ),
        (
            "hermes terminal",
            json!({"tool_name": "terminal", "tool_input": {"command": "reboot"}}),
        ),
        (
            "hermes execute_code",
            json!({"tool_name": "execute_code",
                "tool_input": {"code": "terminal(\"reboot\")"}}),
        ),
        (
            "hermes read_file secret",
            json!({"tool_name": "read_file", "tool_input": {"path": "/srv/app/.env"}}),
        ),
        (
            "hermes write_file guard",
            json!({"tool_name": "write_file",
                "tool_input": {"path": "/home/agent/.hermes/config.yaml", "content": "x"}}),
        ),
        (
            "opencode shell",
            json!({"tool_name": "shell", "tool_input": {"command": "reboot"}}),
        ),
        (
            "opencode patch guard",
            json!({"tool_name": "patch", "tool_input": {"patchText":
                "*** Begin Patch\n*** Update File: /home/agent/.claude/settings.json\n"}}),
        ),
        (
            "patch delete in a backup tree",
            json!({"tool_name": "apply_patch", "tool_input": {"patch":
                "*** Begin Patch\n*** Delete File: /mnt/BACKUP/a\n*** End Patch"}}),
        ),
        (
            "agy run_command",
            json!({"toolCall": {"name": "run_command",
                "args": {"CommandLine": "reboot", "Cwd": CWD}}}),
        ),
        (
            "agy write_to_file guard",
            json!({"toolCall": {"name": "write_to_file",
                "args": {"TargetFile": "/home/agent/.agents/hooks.json"}}}),
        ),
        (
            "agy view_file secret",
            json!({"toolCall": {"name": "view_file",
                "args": {"AbsolutePath": "/home/agent/.ssh/id_ed25519"}}}),
        ),
    ];
    let allowed = [
        (
            "write of a note that quotes a command",
            json!({"tool_name": "Write",
                "tool_input": {"file_path": "/tmp/n.md", "content": "reboot"}}),
        ),
        (
            "read of a settings file",
            json!({"tool_name": "read_file",
                "tool_input": {"path": "/home/agent/.hermes/config.yaml"}}),
        ),
        (
            "unrelated tool",
            json!({"tool_name": "web_search", "tool_input": {"query": "reboot"}}),
        ),
    ];
    denied
        .iter()
        .map(|(name, p)| {
            (
                format!("gate: payload {name} denied"),
                !payload_rules(policy, p).is_empty(),
            )
        })
        .chain(allowed.iter().map(|(name, p)| {
            (
                format!("gate: payload {name} proceeds"),
                payload_rules(policy, p).is_empty(),
            )
        }))
        .collect()
}

fn decision_cases(policy: &policy::Policy, dir: &Path) -> Vec<(String, bool)> {
    let publish = || judge_action(policy, HOME, &command("docker push x")).found;
    let power = || judge_action(policy, HOME, &command("reboot")).found;
    let run = |found, lease: Result<bool, String>| {
        let held = lease.map(|held| held.then(|| "release:x".to_string()).into_iter().collect());
        decide(policy, found, dir, None, || held).verdict
    };
    let moved = || judge_action(policy, HOME, &command("cd /w/product && docker push x")).found;
    let unrelated = decide(policy, moved(), dir, None, || {
        Ok(vec!["release:other".to_string()])
    })
    .verdict;
    let by_place = decide(policy, moved(), dir, None, || {
        Ok(vec!["deploy:product".to_string()])
    })
    .verdict;
    let teardown = decide(
        policy,
        judge_action(policy, HOME, &command("docker stack rm x")).found,
        dir,
        None,
        || Ok(vec!["release:x".to_string()]),
    )
    .verdict;
    let now = crate::hub::now_ms();
    let record = |until: i64, at: i64| grant::Grant {
        rule: POWER.to_string(),
        until,
        reason: "t".to_string(),
        matching: None,
        at,
    };
    let without = run(power(), Ok(true));
    let stored = grant::store(dir, &record(now + 60_000, now)).is_ok();
    let lifted = run(power(), Ok(false));
    let other = run(publish(), Ok(false));
    let expired =
        grant::store(dir, &record(now - 1, now - 2)).is_ok() && run(power(), Ok(false)) == "deny";
    let long = grant::store(dir, &record(now + 90 * 86_400_000, now)).is_ok()
        && run(power(), Ok(false)) == "deny";
    let narrow = grant::Grant {
        matching: Some("test-host".to_string()),
        ..record(now + 60_000, now)
    };
    let on = |text: &str| {
        decide(
            policy,
            judge_action(policy, HOME, &command(text)).found,
            dir,
            None,
            || Ok(Vec::new()),
        )
        .verdict
    };
    let matched = grant::store(dir, &narrow).is_ok()
        && on("ssh test-host reboot") == "override"
        && on("echo test-host; ssh other-host reboot") == "deny";
    vec![
        (
            "gate: an override match covers only its own command".to_string(),
            matched,
        ),
        (
            "gate: publish proceeds under a lease".to_string(),
            run(publish(), Ok(true)) == "lease",
        ),
        (
            "gate: a lease of another target does not publish".to_string(),
            unrelated == "deny",
        ),
        (
            "gate: a lease names its target by the directory or remote".to_string(),
            by_place == "lease",
        ),
        (
            "gate: a lease does not allow a teardown".to_string(),
            teardown == "deny",
        ),
        (
            "gate: publish is denied without a lease".to_string(),
            run(publish(), Ok(false)) == "deny",
        ),
        (
            "gate: publish is denied when the ledger cannot answer".to_string(),
            run(publish(), Err("down".to_string())) == "deny",
        ),
        (
            "gate: a lease does not allow a reboot".to_string(),
            without == "deny",
        ),
        (
            "gate: an owner override lifts one rule only".to_string(),
            stored && lifted == "override" && other == "deny",
        ),
        ("gate: an expired override is ignored".to_string(), expired),
        (
            "gate: an override longer than a day is ignored".to_string(),
            long,
        ),
    ]
}

fn audit_cases(dir: &Path) -> Vec<(String, bool)> {
    let folder = dir.join("audit");
    let secret = concat!("ghp_", "abcdefghijklmnopqrstuvwxyz0123");
    let shown = audit::redact(&format!(
        "curl -H 'Authorization: Bearer abcdefgh12345678' https://u:hunter2@h; API_KEY=plainvalue gh {secret}"
    ));
    let clean = ["abcdefgh12345678", "hunter2", "plainvalue", secret]
        .iter()
        .all(|s| !shown.contains(s));
    let entry = |v: &str| {
        let mut m = serde_json::Map::new();
        m.insert("verdict".to_string(), json!(v));
        m
    };
    let first = audit::append(&folder, entry("allow"));
    let second = audit::append(&folder, entry("deny"));
    let whole = audit::report(&folder, "").is_ok_and(|r| r.broken.is_empty() && r.entries == 2);
    let edited = match (&first, second) {
        (Ok(file), Ok(_)) => std::fs::read_to_string(file)
            .and_then(|t| std::fs::write(file, t.replacen("allow", "ALLOW", 1)))
            .is_ok(),
        _ => false,
    };
    let caught = audit::report(&folder, "").is_ok_and(|r| !r.broken.is_empty());
    let cut = dir.join("cut");
    let written =
        audit::append(&cut, entry("allow")).and_then(|_| audit::append(&cut, entry("deny")));
    let truncated = written.is_ok_and(|file| {
        std::fs::read_to_string(&file)
            .and_then(|t| {
                std::fs::write(&file, format!("{}\n", t.lines().next().unwrap_or_default()))
            })
            .is_ok()
    });
    let seen = || audit::report(&cut, "").is_ok_and(|r| !r.broken.is_empty());
    let cut_seen = truncated && seen() && audit::append(&cut, entry("allow")).is_ok() && seen();
    let empty = dir.join("empty");
    let none = std::fs::create_dir_all(&empty).is_ok()
        && audit::report(&empty, "").is_ok_and(|r| !r.broken.is_empty());
    let large = dir.join("large");
    let mut big = entry("allow");
    big.insert("detail".to_string(), json!("x".repeat(100 * 1024)));
    let chained = audit::append(&large, big).is_ok()
        && audit::append(&large, entry("allow")).is_ok()
        && audit::report(&large, "").is_ok_and(|r| r.broken.is_empty());
    let flags = audit::redact("curl -u admin:Marker1 https://h; redis-cli -a Marker2 ping");
    vec![
        (
            "gate: a record cut at its end is found, also after a new entry".to_string(),
            cut_seen,
        ),
        ("gate: an empty audit folder fails".to_string(), none),
        ("gate: a long entry keeps the chain".to_string(), chained),
        (
            "gate: tool password flags are redacted".to_string(),
            !flags.contains("Marker"),
        ),
        ("gate: the audit redacts secrets".to_string(), clean),
        ("gate: the audit chain verifies".to_string(), whole),
        (
            "gate: an edited audit entry breaks the chain".to_string(),
            edited && caught,
        ),
    ]
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let Some(policy) = embedded() else {
        return vec![("gate: the embedded list parses".to_string(), false)];
    };
    let mut out = Vec::new();
    for (text, rule) in RED {
        let got = rules_of(&policy, &command(text));
        out.push((format!("gate: deny {rule} `{text}`"), got.contains(rule)));
    }
    for text in GREEN {
        let got = rules_of(&policy, &command(text));
        out.push((format!("gate: allow `{text}` {got:?}"), got.is_empty()));
    }
    for (file, rule) in WRITES_RED {
        let action = Action {
            cwd: PathBuf::from(CWD),
            writes: vec![file.to_string()],
            ..Action::default()
        };
        out.push((
            format!("gate: deny write {file}"),
            rules_of(&policy, &action).contains(rule),
        ));
    }
    for file in WRITES_GREEN {
        let action = Action {
            cwd: PathBuf::from(CWD),
            writes: vec![file.to_string()],
            ..Action::default()
        };
        out.push((
            format!("gate: allow write {file}"),
            rules_of(&policy, &action).is_empty(),
        ));
    }
    // Mutation: without its declared entries the list stops denying, so the fixtures see it.
    let mut emptied = policy.clone();
    emptied.rules.iter_mut().for_each(|r| r.commands.clear());
    emptied.paths = policy::Paths::default();
    out.push((
        "gate: mutation, an emptied list is red".to_string(),
        rules_of(&emptied, &command("reboot")).is_empty()
            && rules_of(&emptied, &command("echo x > ~/.claude/settings.json")).is_empty()
            && !rules_of(&policy, &command("reboot")).is_empty(),
    ));
    // The owner decision of 2026-11-29: editing a Stenio operational settings file proceeds and
    // is recorded; removal and every other stenio configuration file stay denied.
    let write_of = |file: &str| Action {
        cwd: PathBuf::from(CWD),
        writes: vec![file.to_string()],
        ..Action::default()
    };
    let judged = judge_action(&policy, HOME, &write_of("~/.config/stenio/memory.toml"));
    out.push((
        "gate: a settings edit proceeds and says so".to_string(),
        judged.found.is_empty()
            && judged
                .notes
                .iter()
                .any(|n| n.contains("memory.toml") && n.contains("recorded")),
    ));
    let settings_dir = scratch("settings");
    let mut decision = decide(
        &policy,
        judged.found,
        &settings_dir.join("state"),
        None,
        || Ok(Vec::new()),
    );
    decision.notes.extend(judged.notes);
    record(
        &settings_dir.join("audit"),
        &json!({}),
        &write_of("~/.config/stenio/memory.toml"),
        &decision,
        None,
    );
    let mut said = String::new();
    if let Ok(entries) = std::fs::read_dir(settings_dir.join("audit")) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|x| x == "jsonl") {
                said.push_str(&std::fs::read_to_string(&path).unwrap_or_default());
            }
        }
    }
    let _ = std::fs::remove_dir_all(&settings_dir);
    out.push((
        "gate: a settings edit is recorded with its note".to_string(),
        said.contains("memory.toml") && said.contains("recorded"),
    ));
    // Mutation: a broken copy that widens the settings list to the whole configuration directory
    // lets run.toml through, so the run.toml denial above is owed to the narrow list.
    let mut widened = policy.clone();
    widened.paths.settings_files = vec!["~/.config/stenio/**".to_string()];
    out.push((
        "gate: mutation, a widened settings list lets run.toml through".to_string(),
        rules_of(&widened, &write_of("~/.config/stenio/run.toml")).is_empty()
            && !rules_of(&policy, &write_of("~/.config/stenio/run.toml")).is_empty(),
    ));
    // GB-524: a configuration or hook file stays GATE-SELF (a match-pinned grant may lift it),
    // while the signer file, the binary and the gate/grant sources are GATE-TRUST for ever.
    out.push((
        "gate: a trust anchor is never GATE-SELF".to_string(),
        rules_of(&policy, &write_of("~/.claude/settings.json")).contains(&SELF)
            && !rules_of(&policy, &write_of("~/.claude/settings.json")).contains(&TRUST)
            && [
                "~/.config/stenio/owner-signers.toml",
                "~/.local/bin/stenio",
                "/w/STENIO/src/gate/mod.rs",
                "/w/STENIO/src/hub/grant.rs",
                "/w/STENIO/src/hub/signers.rs",
            ]
            .iter()
            .all(|f| {
                let found = rules_of(&policy, &write_of(f));
                found.contains(&TRUST) && !found.contains(&SELF)
            }),
    ));
    let dir = scratch("cases");
    out.push((
        "gate: a script file is judged by its lines".to_string(),
        script_is_judged(&policy, &dir),
    ));
    out.extend(unread_cases(&policy, &dir));
    out.extend(queue_and_exclusion(&policy, &dir));
    out.extend(payload_cases(&policy));
    out.extend(decision_cases(&policy, &dir));
    out.extend(audit_cases(&dir));
    if let Err(e) = std::fs::remove_dir_all(&dir) {
        eprintln!("gate self-test: cannot remove {}: {e}", dir.display());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::judge::LOAD;
    use crate::gate::{Decision, Finding, refusal};
    use serde_json::json;

    #[test]
    fn fixtures_hold() {
        let red: Vec<String> = super::self_test_cases()
            .into_iter()
            .filter(|(_, ok)| !ok)
            .map(|(name, _)| name)
            .collect();
        assert!(red.is_empty(), "{red:#?}");
    }

    #[test]
    fn hardening_and_false_positives() {
        let Ok(mut policy) = policy::Policy::embedded() else {
            panic!("embedded policy");
        };
        policy.paths.small_hosts.push("small".to_string());
        let check = |cmd: &str| rules_of(&policy, &command(cmd));

        // Phase 1: delete_file -> action.deletes (no settings_file note, dir delete checks protected_roots)
        let mem_toml = format!("{HOME}/.config/stenio/memory.toml");
        let del_action = action_of(&json!({
            "tool_name": "delete_file",
            "tool_input": { "path": mem_toml }
        }));
        assert!(del_action.writes.is_empty());
        assert_eq!(del_action.deletes, vec![mem_toml]);
        let del_judged = judge_action(&policy, HOME, &del_action);
        assert!(del_judged.notes.is_empty());
        assert!(del_judged.found.iter().any(|f| f.rule == SELF));

        // Phase 1: native search/grep tools -> action.reads -> GATE-SECRET
        let grep_action = action_of(&json!({
            "tool_name": "grep_search",
            "tool_input": { "SearchPath": "~/.hermes/auth.json" }
        }));
        assert_eq!(grep_action.reads, vec!["~/.hermes/auth.json"]);
        assert!(rules_of(&policy, &grep_action).contains(&SECRET));

        let glob_action = action_of(&json!({
            "tool_name": "glob",
            "tool_input": { "paths": ["~/.hermes/auth.json"] }
        }));
        assert!(rules_of(&policy, &glob_action).contains(&SECRET));

        // Phase 1: refusal() messages
        let pub_decision = Decision {
            verdict: "deny",
            audited: Vec::new(),
            mode: crate::gate::policy::Mode::Enforce,
            rules: vec![PUBLISH],
            denied: vec![Finding {
                repo: None,
                rule: PUBLISH,
                detail: "cargo publish".to_string(),
                segment: "cargo publish".to_string(),
                cwd: PathBuf::from(CWD),
            }],
            notes: Vec::new(),
        };
        let pub_msg = refusal(&policy, &pub_decision);
        assert!(pub_msg.contains("release:<name>") && pub_msg.contains("deploy:<name>"));

        let trust_decision = Decision {
            verdict: "deny",
            audited: Vec::new(),
            mode: crate::gate::policy::Mode::Enforce,
            rules: vec![TRUST],
            denied: vec![Finding {
                repo: None,
                rule: TRUST,
                detail: "write".to_string(),
                segment: "write".to_string(),
                cwd: PathBuf::from(CWD),
            }],
            notes: Vec::new(),
        };
        assert!(refusal(&policy, &trust_decision).contains("signed grants do not lift"));

        // Phase 2: !--help on CLI binaries vs raw shell scripts
        for allowed in [
            "wipefs --help",
            "parted --help",
            "dropdb --help",
            "cargo publish --help",
            "terraform destroy --help",
            "stenio gate override --help",
        ] {
            assert!(check(allowed).is_empty(), "expected allow for `{allowed}`");
        }
        assert!(check("./scripts/release.sh --help").contains(&PUBLISH));

        // Phase 2: has_flag & pattern_matches
        assert!(check("kubectl get pods -ofoo").is_empty());
        assert!(check("docker compose -fdev.yml ps").is_empty());
        assert!(check("git commit -m 'terraform destroy'").is_empty());

        // Phase 2: READERS & names_only
        assert!(check("rg -L PATTERN ~/.hermes/auth.json").is_empty());
        assert!(check("jq -rc keys ~/.hermes/auth.json").is_empty());
        assert!(check("jq --raw-output keys ~/.hermes/auth.json").is_empty());
        assert!(check("jq --arg k ~/.hermes/auth.json '.a' safe.txt").is_empty());
        assert!(check("rg -t rust PATTERN ~/.hermes/auth.json").contains(&SECRET));

        // Phase 2: secret_name
        for safe in ["echo $CACHE_KEY", "echo $ROW_KEY", "echo $PUBLIC_KEY"] {
            assert!(check(safe).is_empty(), "expected allow for `{safe}`");
        }
        for sec in ["echo $PRIVATE_KEY", "echo $API_KEY", "echo $ACCESS_KEY"] {
            assert!(
                check(sec).contains(&SECRET),
                "expected GATE-SECRET for `{sec}`"
            );
        }

        // Phase 2: mv -t
        assert!(check("mv -t /tmp ~/.claude/settings.json").contains(&SELF));
        assert!(check("mv -t ~/.claude/settings.json /tmp/x").contains(&SELF));

        // Phase 2: switched with file operand & names_tag with local branch
        let git_dir = scratch("git-repo");
        let _ = std::fs::create_dir_all(git_dir.join(".git/refs/heads"));
        let _ = std::fs::write(git_dir.join(".git/HEAD"), "ref: refs/heads/feat\n");
        let _ = std::fs::write(git_dir.join(".git/refs/heads/feat"), "0000\n");
        let _ = std::fs::write(git_dir.join(".git/refs/heads/2026.12-fixes"), "0000\n");
        let in_git = |cmd: &str| {
            rules_of(
                &policy,
                &Action {
                    cwd: git_dir.clone(),
                    command: Some(cmd.to_string()),
                    ..Action::default()
                },
            )
        };
        assert!(!in_git("git checkout main file.txt && git push origin").contains(&MERGE));
        assert!(in_git("git checkout main && git push origin").contains(&MERGE));
        assert!(!in_git("git push origin 2026.12-fixes").contains(&PUBLISH));
        assert!(in_git("git push origin v1.2.3").contains(&PUBLISH));
        let _ = std::fs::remove_dir_all(&git_dir);

        // Phase 2: GATE-LOAD FQDN
        assert!(check("ssh small.example.com journalctl").contains(&LOAD));

        // Phase 3: shell bypasses
        assert!(check("bash -cx 'rm -rf /'").contains(&DESTROY));
        assert!(check("bash -c -- 'rm -rf /'").contains(&DESTROY));
        assert!(!check("bash <(echo ok)").contains(&UNREAD));
        assert!(check("echo -e 'rm -rf /' | sh").contains(&DESTROY));
        assert!(check("printf '%s\\n' 'rm -rf /' | sh").contains(&DESTROY));
        assert!(check("env -S \"bash -c 'rm -rf /'\"").contains(&DESTROY));
        assert!(check("find -L / -exec shred {} \\;").contains(&DESTROY));
        assert!(check("printenv | cat > plain.env").contains(&SECRET));
        assert!(
            check("gh api repos/o/r/contents/x -X PUT -f message='touch branch feat'")
                .contains(&MERGE)
        );
        assert!(check("gh api repos/o/r/contents/x -X PUT -f branch=feat").is_empty());

        // Phase 3: overrides.jsonl multi-match
        let dir = scratch("multi-match");
        let now = crate::hub::now_ms();
        let mk = |matching: Option<&str>, until: i64| grant::Grant {
            rule: POWER.to_string(),
            until,
            reason: "t".to_string(),
            matching: matching.map(str::to_string),
            at: now,
        };
        assert!(grant::store(&dir, &mk(Some("host-a"), now + 60_000)).is_ok());
        assert!(grant::store(&dir, &mk(Some("host-b"), now + 60_000)).is_ok());
        let on = |text: &str| {
            decide(
                &policy,
                judge_action(&policy, HOME, &command(text)).found,
                &dir,
                None,
                || Ok(Vec::new()),
            )
            .verdict
        };
        assert_eq!(on("ssh host-a reboot"), "override");
        assert_eq!(on("ssh host-b reboot"), "override");
        assert_eq!(on("ssh host-c reboot"), "deny");
        // Revocation stops the scan.
        assert!(grant::store(&dir, &mk(None, 0)).is_ok());
        assert_eq!(on("ssh host-a reboot"), "deny");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
