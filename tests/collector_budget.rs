//! GB-202: the collector ceiling comes from the data file and is compared with a captured
//! `systemctl show` and `docker stats`, so the check is provable on a runner with neither systemd
//! units of its own nor the host's containers.
//!
//! The three cases the queue item names are here end to end: a unit with no limit, a unit inside
//! its ceiling and a unit above it, plus a container above its memory ceiling and a collector that
//! runs with no row at all.

use std::path::{Path, PathBuf};
use std::process::Command;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "stenio-collector-budget-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        assert!(std::fs::create_dir_all(&root).is_ok());
        Scratch(root)
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let path = self.0.join(name);
        assert!(std::fs::write(&path, content).is_ok(), "write {name}");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const BUDGETS: &str = "\
# host scope name cpu_pct mem_mib
*      unit  hl-container-metrics  25 64
*      unit  hl-node-metrics       50 128
*      unit  hl-disk-metrics       25 128
*      container node-exporter     10 48
*      container promtail          10 96
";

const SHOW_UNBOUNDED: &str = "Id=hl-container-metrics.service
CPUQuotaPerSecUSec=infinity
CPUWeight=[not set]
MemoryMax=infinity
ActiveState=inactive
UnitFileState=static

Id=hl-node-metrics.service
CPUQuotaPerSecUSec=200ms
CPUWeight=100
MemoryMax=67108864
ActiveState=active
UnitFileState=enabled

Id=hl-disk-metrics.service
CPUQuotaPerSecUSec=500ms
CPUWeight=100
MemoryMax=134217728
ActiveState=inactive
UnitFileState=static

Id=hl-fan-metrics.service
CPUQuotaPerSecUSec=250ms
CPUWeight=100
MemoryMax=33554432
ActiveState=activating
UnitFileState=static

Id=hl-dead-metrics.service
CPUQuotaPerSecUSec=infinity
CPUWeight=[not set]
MemoryMax=infinity
ActiveState=inactive
UnitFileState=disabled

Id=hl-wol-relay.service
CPUQuotaPerSecUSec=infinity
CPUWeight=[not set]
MemoryMax=infinity
ActiveState=active
UnitFileState=enabled
";

const SHOW_WITHIN: &str = "Id=hl-container-metrics.service
CPUQuotaPerSecUSec=200ms
CPUWeight=100
MemoryMax=67108864
ActiveState=inactive
UnitFileState=static

Id=hl-node-metrics.service
CPUQuotaPerSecUSec=200ms
CPUWeight=100
MemoryMax=67108864
ActiveState=active
UnitFileState=enabled

Id=hl-disk-metrics.service
CPUQuotaPerSecUSec=250ms
CPUWeight=100
MemoryMax=134217728
ActiveState=inactive
UnitFileState=static
";

const STATS: &str = "node-exporter|0.31%|45.2MiB / 48MiB
promtail|1.80%|120MiB / 96MiB
";

const STATS_WITHIN: &str = "node-exporter|0.31%|45.2MiB / 48MiB
promtail|0.40%|40MiB / 96MiB
";

fn run(budgets: &Path, show: &Path, stats: &Path) -> std::process::Output {
    let out = Command::new(env!("CARGO_BIN_EXE_stenio"))
        .args(["hostops", "collector-budget", "--host", "ybytu"])
        .arg("--budgets")
        .arg(budgets)
        .arg("--units-file")
        .arg(show)
        .arg("--stats-file")
        .arg(stats)
        .output();
    match out {
        Ok(o) => o,
        Err(e) => panic!("the engine must start: {e}"),
    }
}

#[test]
fn an_unbounded_collector_and_a_broken_ceiling_fail_with_both_numbers() {
    let dir = Scratch::new("fail");
    let out = run(
        &dir.write("budgets.txt", BUDGETS),
        &dir.write("show.txt", SHOW_UNBOUNDED),
        &dir.write("stats.txt", STATS),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "findings exit 1\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    for expected in [
        "FAIL OPS-COLLECTOR-COST-BUDGET unit hl-container-metrics.service has no CPUQuota",
        "declared ceiling of 25% of a core is unenforced",
        "unit hl-container-metrics.service has no MemoryMax",
        "unit hl-disk-metrics.service CPUQuota is 50% of a core, above the declared ceiling of 25%",
        "container promtail spends 120 MiB, above the declared ceiling of 96 MiB",
        "collector unit hl-fan-metrics.service has no row in the budget file",
        "note: 1 collector unit(s) can spend nothing here",
        "5 item(s) checked",
    ] {
        assert!(
            stdout.contains(expected),
            "missing {expected:?}\nstdout:\n{stdout}"
        );
    }
    // A unit inside its ceiling and a unit that collects nothing must stay quiet.
    assert!(
        !stdout.contains("hl-node-metrics.service"),
        "stdout:\n{stdout}"
    );
    assert!(
        !stdout.contains("hl-wol-relay.service"),
        "stdout:\n{stdout}"
    );
    // A disabled collector cannot spend anything: named in the note, never a FAIL.
    assert!(
        !stdout.contains("FAIL OPS-COLLECTOR-COST-BUDGET collector unit hl-dead-metrics.service"),
        "stdout:\n{stdout}"
    );
}

#[test]
fn a_host_inside_every_declared_ceiling_passes() {
    let dir = Scratch::new("pass");
    let out = run(
        &dir.write("budgets.txt", BUDGETS),
        &dir.write("show.txt", SHOW_WITHIN),
        &dir.write("stats.txt", STATS_WITHIN),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "a clean host exits 0\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("PASS OPS-COLLECTOR-COST-BUDGET ybytu: 5 item(s) checked"),
        "stdout:\n{stdout}"
    );
}

#[test]
fn a_missing_data_file_is_unreadable_not_a_pass() {
    let dir = Scratch::new("missing");
    let out = run(
        &dir.0.join("absent.txt"),
        &dir.write("show.txt", SHOW_WITHIN),
        &dir.write("stats.txt", STATS_WITHIN),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(2),
        "unreadable input exits 2\nstdout:\n{}\nstderr:\n{stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        stderr.contains("UNREADABLE OPS-COLLECTOR-COST-BUDGET"),
        "stderr:\n{stderr}"
    );
}
