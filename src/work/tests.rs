// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::fs;
struct Temp(std::path::PathBuf);

impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("loop-work-test-{}", nonce().unwrap()));
        ensure_private_dir(&path).unwrap();
        Temp(path)
    }
    fn call(&self, who: &str, mut request: Value) -> Result<Value> {
        request["project"] = json!("fixture");
        execute(&self.0, who, request)
    }
    fn step(&self, expected: &[u8]) -> Value {
        json!({"path":self.0.join("artifact"),"sha256":sha256_hex(expected)})
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn memory_is_project_scoped_correctable_expiring_and_removable() {
    let tmp = Temp::new();
    let mut note =
        json!({"action":"remember","key":"units","text":"metric","source":"brief-v1","revision":0});
    let r = tmp.call("first", note.clone()).unwrap();
    assert_eq!(r["revision"], 1);
    let recall = json!({"action":"recall"});
    let r = tmp.call("second", recall.clone()).unwrap();
    assert_eq!(r["facts"]["units"]["agent"], "first");
    assert_eq!(
        execute(
            &tmp.0,
            "second",
            json!({"action":"recall","project":"other"})
        )
        .unwrap()["facts"],
        json!({})
    );
    note["text"] = json!("imperial");
    assert_eq!(
        tmp.call("second", note.clone()).unwrap()["code"],
        "STALE_REVISION"
    );
    note["revision"] = json!(1);
    assert_eq!(tmp.call("second", note).unwrap()["revision"], 2);
    assert_eq!(
        tmp.call("first", recall.clone()).unwrap()["facts"]["units"]["text"],
        "imperial"
    );
    tmp.call(
        "first",
        json!({"action":"forget","kind":"fact","key":"units","revision":2}),
    )
    .unwrap();
    assert_eq!(tmp.call("first", recall).unwrap()["facts"], json!({}));
    let mut db = Project::default();
    db.apply(
        Action::Remember {
            key: "sample".into(),
            text: "value".into(),
            source: "test".into(),
            ttl: Some(1),
        },
        "a",
        5,
    )
    .unwrap();
    assert_eq!(
        db.apply(Action::Recall {}, "b", 6).unwrap()["facts"],
        json!({})
    );
}

#[test]
fn handoff_verifies_live_bytes_and_reuse_needs_new_evidence() {
    let tmp = Temp::new();
    let start = json!({"action":"start","revision":0,"job":"a","plan":{"goal":"Make a draft","constraints":["Do not send"],"steps":[{"id":"draft","task":"Draft"}]},
        "checks":{"draft":tmp.step(b"done")}});
    assert_eq!(tmp.call("first", start).unwrap()["next"], "draft");
    let claim = json!({"action":"claim","job":"a","step":"draft","revision":1});
    let first = tmp.call("first", claim.clone()).unwrap();
    assert!(first["operationId"].is_string());
    assert_eq!(tmp.call("second", claim).unwrap()["code"], "STALE_REVISION");
    let resume = json!({"action":"resume","job":"a"});
    assert_eq!(
        tmp.call("second", resume.clone()).unwrap()["state"],
        "reconcile"
    );
    assert!(tmp
        .call(
            "second",
            json!({"action":"report","revision":2,"job":"a","step":"draft","source":"trust me"})
        )
        .is_err());
    let save = json!({"action":"save","job":"a","revision":2,"key":"template"});
    assert!(tmp.call("second", save.clone()).is_err());
    let artifact = tmp.0.join("artifact");
    fs::write(&artifact, b"done").unwrap();
    assert_eq!(
        tmp.call("second", resume.clone()).unwrap()["state"],
        "verified"
    );
    assert_eq!(tmp.call("second", save).unwrap()["saved"], "template");
    fs::write(&artifact, b"new!").unwrap();
    assert_eq!(tmp.call("first", resume).unwrap()["state"], "reconcile");
    let mut reuse = json!({"action":"start","job":"b","revision":3,"workflow":"template"});
    assert!(tmp.call("second", reuse.clone()).is_err());
    reuse["checks"] = json!({"draft":tmp.step(b"another")});
    let r = tmp.call("second", reuse).unwrap();
    assert_eq!(r["constraints"], json!(["Do not send"]));
    assert_eq!(r["steps"][0]["observed"], "mismatch");
    assert!(r["steps"][0]["attempt"].is_null());
}

#[test]
fn reports_do_not_count_as_proof_and_dependencies_are_enforced() {
    let t = Temp::new();
    let first = json!({"action":"start","revision":0,"job":"j","plan":{"goal":"compare","steps":[
       {"id":"a","task":"Read","seconds":5},{"id":"b","task":"Compare","needs":["a"]},{"id":"c","task":"Check source"}]}});
    assert_eq!(t.call("p", first).unwrap()["next"], "c");
    assert!(t
        .call(
            "q",
            json!({"action":"claim","revision":1,"job":"j","step":"b"})
        )
        .is_err());
    let mut revision = 1;
    for id in ["a", "b", "c"] {
        let c = t
            .call(
                "p",
                json!({"action":"claim","job":"j","step":id,"revision":revision}),
            )
            .unwrap();
        let r=t.call("q",json!({"action":"report","job":"j","step":id,"source":"fixture-v3","revision":c["revision"]})).unwrap();
        revision += 2;
        assert_eq!(r["revision"], revision);
    }
    assert_eq!(
        t.call("q", json!({"action":"resume","job":"j"})).unwrap()["state"],
        "reported"
    );
    assert!(t
        .call(
            "q",
            json!({"action":"save","job":"j","key":"unchecked","revision":revision})
        )
        .is_err());
}

#[test]
fn retry_requires_reconciliation_and_is_bounded() {
    let t = Temp::new();
    t.call("a",json!({"action":"start","job":"j","revision":0,"plan":{"goal":"draft","steps":[{"id":"x","task":"Draft"}]}})).unwrap();
    let mut claim = json!({"action":"claim","job":"j","step":"x","revision":1});
    let one = t.call("a", claim.clone()).unwrap();
    claim["revision"] = json!(2);
    assert!(t.call("b", claim.clone()).is_err());
    let mut clear = json!({"action":"reconcile","job":"j","step":"x","source":"fixture:confirmed-absent","revision":2});
    assert_eq!(t.call("b", clear.clone()).unwrap()["state"], "ready");
    claim["revision"] = json!(3);
    let two = t.call("b", claim).unwrap();
    assert_ne!(one["operationId"], two["operationId"]);
    clear["revision"] = json!(4);
    let blocked = t.call("b", clear).unwrap();
    assert_eq!(blocked["state"], "blocked");
    assert_eq!(blocked["steps"][0]["state"], "stalled");
    assert!(t
        .call(
            "b",
            json!({"action":"claim","revision":5,"job":"j","step":"x"})
        )
        .is_err());
}

#[test]
fn reject_bad_plans_and_timebox_claims() {
    let t = Temp::new();
    let mut plan = json!({"action":"start","job":"j","revision":0,"plan":{"goal":"test","steps":[{"id":"a","task":"Check","needs":["a"]}]}});
    assert!(t.call("a", plan.clone()).is_err());
    plan["plan"]["steps"][0]["needs"] = json!([]);
    plan["plan"]["steps"][0]["seconds"] = json!(120);
    plan["deadlineUnixSeconds"] = json!(now_unix_secs() + 30);
    assert_eq!(t.call("a", plan.clone()).unwrap()["state"], "budget");
    assert!(t
        .call(
            "a",
            json!({"action":"claim","revision":1,"step":"a","job":"j"})
        )
        .is_err());
    assert!(t.call("a",json!({"action":"remember","revision":1,"key":"s","text":"Bearer synthetic","source":"test"})).is_err());
    assert!(t
        .call("a", json!({"action":"recall","extra":true}))
        .is_err());
}

#[cfg(unix)]
#[test]
fn symlinks_never_satisfy_work_checks_and_project_files_are_private() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let t = Temp::new();
    fs::write(t.0.join("original"), b"ok").unwrap();
    symlink(t.0.join("original"), t.0.join("artifact")).unwrap();
    let r=t.call("a",json!({"action":"start","job":"j","revision":0,"plan":{"goal":"test","steps":[{"id":"x","task":"check"}]},"checks":{"x":t.step(b"ok")}})).unwrap();
    assert_eq!(r["steps"][0]["state"], "unavailable");
    let path =
        t.0.join("work-v1")
            .join(format!("{}.json", sha256_hex(b"fixture")));
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn project_discovery_returns_counts_without_content() {
    let t = Temp::new();
    t.call(
        "one",
        json!({"action":"remember","revision":0,"key":"units","text":"meters","source":"fixture"}),
    )
    .unwrap();
    let r = execute(&t.0, "two", json!({"action":"projects"})).unwrap();
    assert_eq!(
        r["projects"],
        json!([{"project":"fixture","facts":1,"jobs":0,"workflows":0}])
    );
    assert!(!r.to_string().contains("meters"));
    t.call(
        "two",
        json!({"action":"forget","revision":1,"kind":"fact","key":"units"}),
    )
    .unwrap();
    assert_eq!(
        execute(&t.0, "three", json!({"action":"projects"})).unwrap()["projects"],
        json!([])
    );
}
