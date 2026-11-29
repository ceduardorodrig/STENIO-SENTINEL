use super::*;

fn routing() -> HubResult<Routing> {
    Routing::parse(DEFAULTS)
}

fn request(size: &str, risk: &str) -> Request {
    Request {
        size: size.to_string(),
        risk: risk.to_string(),
        ..Request::default()
    }
}

fn picked(answer: &Value) -> &str {
    answer["pick"]["model"].as_str().unwrap_or("none")
}

fn full(account: &str) -> Value {
    sample(account, Some(100.0), "measured", "exhausted")
}

fn room(account: &str) -> Value {
    sample(account, Some(10.0), "measured", "ok")
}

#[test]
fn the_catalogue_block_gives_the_live_ids() {
    let text = "| `outside` |\n<!-- BEGIN GENERATED:c -->\n| Name A | `a-1` | fam |\n| B | `b-2` | - |\n<!-- END GENERATED:c -->\n| `after` |";
    let found = catalogue_models(text, "c").unwrap_or_default();
    assert_eq!(found.into_iter().collect::<Vec<_>>(), ["a-1", "b-2"]);
    assert!(catalogue_models(text, "other").is_none());
    assert!(
        catalogue_models("<!-- BEGIN GENERATED:c -->\n<!-- END GENERATED:c -->", "c").is_none()
    );
}

#[test]
fn a_model_that_left_the_catalogue_is_excluded_and_new_ones_are_counted() -> HubResult<()> {
    let live: BTreeSet<String> = ["deepseek-v4.1-flash", "brand-new"]
        .map(str::to_string)
        .into();
    let out = recommend(&routing()?, &request("s", "low"), &[], Some(&live))?;
    assert_eq!(picked(&out), "deepseek-v4.1-flash");
    assert_eq!(out["undeclared_models"], 1);
    assert!(
        out["excluded"]
            .to_string()
            .contains("not in the live catalogue")
    );
    Ok(())
}

#[test]
fn the_spared_account_waits_even_when_the_others_are_at_the_advisory() -> HubResult<()> {
    let windows = [
        sample(
            "opencode-go",
            Some(85.0),
            "measured",
            "advisory: checkpoint",
        ),
        room("anthropic"),
        room("antigravity"),
    ];
    let out = recommend(&routing()?, &request("s", "low"), &windows, None)?;
    // The account with room comes before the one at its advisory, and both before the spared one.
    assert_eq!(out["pick"]["account"], "antigravity");
    let order: Vec<&str> = out["ranked"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r["account"].as_str())
        .collect();
    assert_eq!(order.first(), Some(&"antigravity"));
    assert!(
        order.ends_with(&["anthropic", "anthropic", "anthropic"]),
        "{order:?}"
    );
    Ok(())
}

#[test]
fn unknown_and_stale_quota_are_reported_not_assumed() -> HubResult<()> {
    let stale = [sample("opencode-go", Some(20.0), "stale", "ok")];
    let out = recommend(&routing()?, &request("m", "low"), &stale, None)?;
    assert_eq!(out["pick"]["quota"]["state"], "stale");
    assert!(out["warning"].as_str().is_some_and(|w| w.contains("stale")));
    let unread = [sample("opencode-go", None, "unknown", "unknown")];
    let out = recommend(&routing()?, &request("m", "low"), &unread, None)?;
    assert_eq!(out["pick"]["quota"]["state"], "unknown");
    assert_eq!(out["pick"]["quota"]["used_pct"], Value::Null);
    Ok(())
}

#[test]
fn nothing_adequate_is_no_pick_with_the_reasons() -> HubResult<()> {
    let windows = [full("opencode-go"), full("anthropic")];
    let out = recommend(&routing()?, &request("l", "high"), &windows, None)?;
    assert_eq!(out["ok"], json!(false));
    assert_eq!(out["pick"], Value::Null);
    assert!(out["excluded"].to_string().contains("exhausted"));
    Ok(())
}

#[test]
fn the_caller_limits_the_harnesses_and_bad_input_is_refused() -> HubResult<()> {
    let mut only = request("s", "low");
    only.harness = vec!["claude-code".to_string()];
    let out = recommend(&routing()?, &only, &[], None)?;
    assert_eq!(picked(&out), "haiku");
    assert!(recommend(&routing()?, &request("xl", "low"), &[], None).is_err());
    assert!(recommend(&routing()?, &request("s", "none"), &[], None).is_err());
    assert!(
        Routing::parse("[[candidate]]\nharness='a'\naccount='a'\nmodel='m'\nlevel=9\ncost=1.0")
            .is_err()
    );
    Ok(())
}
