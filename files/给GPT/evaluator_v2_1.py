# -*- coding: utf-8 -*-
"""D1-1500 evaluator v2.1 — independent re-derivation of conditions 1-5, 8 from original raw evidence.

Minimal revision per GPT建议66:
- cond 8 (strict manifest): exactly the 23 expected unique paths; every table line parseable; no duplicates/missing;
  sha256+size match; companion == sha256(MANIFEST.sha256); EXTERNAL fixed baseline: sha256(MANIFEST.sha256) == KNOWN_V1_MANIFEST_SHA
  and sha256(final/final_result.json) == KNOWN_V1_FINAL_SHA.
- cond 1: re-compare guard pre_delete_precheck.detail.actual vs expected_object.json (9 fields) + load_expected_object vs expected
  + identity SYSTEM + anchor sha + run consistency (not just ok flags).
- cond 2: verify delete detail command template + name == expected.name + group_zero probe + post snapshot absence.
- cond 3: rebuild object set from post/post_snapshot.json rules (total 677; Name/DisplayName/InstanceID counts == 0);
  group_count==0 from postcheck probes (canonical snapshot schema has 7 fields, no Group — documented).
- cond 4: recompute canonical hashes from pre/baseline_snapshot.json and post/post_snapshot.json via phasea_lib.canonicalize;
  compare with baseline constants; profiles: pre/profiles.json vs guard_result post_delete_checks.detail.profiles_after (raw post profiles).
- cond 5: guard_log events (exactly one each) + order + PID == guard_result.pid + run_id/task_name consistency
  + timing cross-check (task start <= guard_start <= guard_result_written <= self_unregister <= guard_end <= postcheck;
  guard_result.started/ended within log window) + task_gone + benchpilot_zero.
- cond 6/7: final write -> read back -> sha256 -> independent sidecar -> read sidecar -> verify (no self-hash embedded).
"""
import os, sys, json, hashlib, re, datetime

RUN_ID = "stageb-d1-20261229-1500"
TASK_NAME = "BenchPilot-D1-Guard-stageb-d1-20261229-1500"
BASELINE_FULL = "daf3b4ac178c8cb11012aa96798ae9f82fcaa87a3fec63c7cb9f5e373ce6ab89"
BASELINE_BASE = "557d1dbc0de3d716c241041373defb3a40c89a19ed8253ada2cd1a5312b79ce9"
BASELINE_FILTER = "e8943f6ebe204aa756f48a545cd26d1766abe4ce3b686a9ea455a823197edccc"
KNOWN_V1_MANIFEST_SHA = "c32cdee4d36d336a14879779c2319bfbe48ac93985b5416501da9abb513f4ad9"
KNOWN_V1_FINAL_SHA = "f65ac8924b561c25dce9337f52bfc09c084c315c5ed9f354ee849da53e97a11e"
EXPECTED_FILES = [
    "final/final_result.json", "final/final_result.sha256", "guard/guard_log.txt", "guard/guard_result.json",
    "phase1/expected_object.json", "phase1/expected_object.sha256", "phase1/expected_object_plan.json",
    "phase1/expected_object_plan.sha256", "phase1/phase1_result.json", "post/post_snapshot.json",
    "post/postcheck_result.json", "pre/baseline_snapshot.json", "pre/precheck_result.json", "pre/probe.ps1",
    "pre/probes.json", "pre/profiles.json", "reports/D1报告-20261229.md", "reports/plan_annex_scripts_sha256.md",
    "task/acl_collection.json", "task/register_input.xml", "task/task.xml", "task/task_result.json", "task/task_sddl.json",
]
PHASEA_SCRIPTS = r"D:/desk-top/NVIDIA DGX Spark黑客松/ic27-tmp/g1a-20261228/phasea/scripts"
DEFAULT_EV = r"D:/desk-top/NVIDIA DGX Spark黑客松/ic27-tmp/g1a-20261229/evidence-stageb/d1/stageb-d1-20261229-1500"
DEFAULT_OUT = r"D:/desk-top/NVIDIA DGX Spark黑客松/ic27-tmp/g1a-20261229/evidence-stageb/d1/stageb-d1-20261229-1500-v2.1"

def sha256_bytes(b): return hashlib.sha256(b).hexdigest()
def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""): h.update(c)
    return h.hexdigest()
def jload(p): return json.load(open(p, encoding="utf-8-sig"))
def _naive(ts):
    try:
        return datetime.datetime.fromisoformat(str(ts)).replace(tzinfo=None)
    except Exception:
        return None

ROW_RE = re.compile(r"^\| `([^`]+)` \| `([0-9a-f]{64})` \| ([0-9]+) \|$")

def verify_evidence_manifest_strict(ev_dir):
    """Strict: exactly EXPECTED_FILES (23 unique), every table line parseable, hashes/sizes match, companion matches,
    external fixed baselines (KNOWN_V1_MANIFEST_SHA / KNOWN_V1_FINAL_SHA) match."""
    r = {"expected_count": len(EXPECTED_FILES)}
    mp = os.path.join(ev_dir, "MANIFEST.sha256"); cp = os.path.join(ev_dir, "MANIFEST.sha256.sha256")
    r["manifest_exists"] = os.path.exists(mp); r["companion_exists"] = os.path.exists(cp)
    if not (r["manifest_exists"] and r["companion_exists"]):
        r["all_ok"] = False; return r
    mb = open(mp, "rb").read(); r["manifest_sha256"] = sha256_bytes(mb)
    r["manifest_sha_matches_known_v1"] = (r["manifest_sha256"] == KNOWN_V1_MANIFEST_SHA)
    comp = open(cp, "r", encoding="utf-8-sig").read().split()
    r["companion_sha256"] = comp[0].lower() if comp else None
    r["companion_matches_manifest"] = (r["companion_sha256"] == r["manifest_sha256"])
    # parse every table line (after the header separator)
    lines = mb.decode("utf-8").splitlines()
    rows = []; unparsed = []
    in_table = False
    for l in lines:
        if l.startswith("|---|---|"):
            in_table = True; continue
        if in_table:
            if not l.strip(): continue
            m = ROW_RE.match(l)
            if m: rows.append((m.group(1), m.group(2), int(m.group(3))))
            else: unparsed.append(l)
    r["rows"] = len(rows); r["unparsed_lines"] = unparsed
    names = [x[0] for x in rows]
    r["unique_paths"] = len(set(names)) == len(names)
    r["duplicates"] = sorted({n for n in names if names.count(n) > 1})
    r["path_set_matches_expected"] = (set(names) == set(EXPECTED_FILES))
    r["missing_paths"] = sorted(set(EXPECTED_FILES) - set(names))
    r["extra_paths"] = sorted(set(names) - set(EXPECTED_FILES))
    bad, missing = [], []
    for name, h, size in rows:
        p = os.path.join(ev_dir, name)
        if not os.path.exists(p): missing.append(name); continue
        d = open(p, "rb").read()
        if len(d) != size or sha256_bytes(d) != h: bad.append(name)
    r["missing_files"] = missing; r["mismatch"] = bad
    v1p = os.path.join(ev_dir, "final", "final_result.json")
    r["v1_final_sha256"] = sha256_file(v1p) if os.path.exists(v1p) else None
    r["v1_final_matches_known"] = (r["v1_final_sha256"] == KNOWN_V1_FINAL_SHA)
    r["all_ok"] = bool(r["manifest_sha_matches_known_v1"] and r["companion_matches_manifest"] and r["rows"] == len(EXPECTED_FILES)
                       and r["unique_paths"] and r["path_set_matches_expected"] and not r["unparsed_lines"]
                       and not r["missing_files"] and not r["mismatch"] and r["v1_final_matches_known"])
    return r

def parse_guard_log(text):
    out = []
    for l in text.splitlines():
        l = l.rstrip("\r")
        if not l.strip(): continue
        m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?[+-]\d{2}:\d{2})\s+(.*)$", l)
        if m: out.append({"ts": m.group(1), "msg": m.group(2).strip()})
    return out

def _canonical_from_snapshot(snap_path):
    """Recompute canonical hash from a raw snapshot file using phasea_lib.canonicalize."""
    if PHASEA_SCRIPTS not in sys.path: sys.path.insert(0, PHASEA_SCRIPTS)
    import phasea_lib as L
    snap = jload(snap_path)
    c = L.canonicalize(snap)
    return {"count": c.get("count"), "canonical_status": c.get("canonical_status"), "failure_count": c.get("failure_count"),
            "base_hash": c.get("base_hash"), "filter_hash": c.get("filter_hash"), "full_hash": c.get("full_hash")}

def evaluate(ev_dir):
    r = {"run_id": RUN_ID, "task_name": TASK_NAME, "evaluator": "evaluator_v2_1.py",
         "evaluated_at": datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S"), "input_evidence_dir": ev_dir}
    man = verify_evidence_manifest_strict(ev_dir)
    r["manifest_verification"] = man
    def lp(rel): return os.path.join(ev_dir, rel)
    need = ["pre/precheck_result.json", "phase1/phase1_result.json", "phase1/expected_object.json", "phase1/expected_object.sha256",
            "task/task_result.json", "guard/guard_result.json", "guard/guard_log.txt", "post/postcheck_result.json",
            "post/post_snapshot.json", "pre/baseline_snapshot.json", "pre/profiles.json", "final/final_result.json"]
    present = {rel: os.path.exists(lp(rel)) for rel in need}
    r["files_present"] = present
    guard = jload(lp("guard/guard_result.json")) if present["guard/guard_result.json"] else None
    logtxt = open(lp("guard/guard_log.txt"), encoding="utf-8-sig").read() if present["guard/guard_log.txt"] else ""
    post = jload(lp("post/postcheck_result.json")) if present["post/postcheck_result.json"] else None
    exp = jload(lp("phase1/expected_object.json")) if present["phase1/expected_object.json"] else None
    taskr = jload(lp("task/task_result.json")) if present["task/task_result.json"] else None
    pre = jload(lp("pre/precheck_result.json")) if present["pre/precheck_result.json"] else None
    v1 = jload(lp("final/final_result.json")) if present["final/final_result.json"] else None
    p1 = jload(lp("phase1/phase1_result.json")) if present["phase1/phase1_result.json"] else None
    post_snap = jload(lp("post/post_snapshot.json")) if present["post/post_snapshot.json"] else None

    # run consistency
    rc = {"precheck_run_id": (pre or {}).get("run_id"), "phase1_run_id": (p1 or {}).get("run_id"),
          "task_run_id": (taskr or {}).get("run_id"), "guard_run_id": (guard or {}).get("run_id"),
          "v1_final_run_id": (v1 or {}).get("run_id"),
          "task_name_phase1": (p1 or {}).get("task_name"), "task_name_task": (taskr or {}).get("task_name"),
          "task_name_guard": (guard or {}).get("task_name"), "task_name_v1": (v1 or {}).get("task_name")}
    ids_ok = all(x == RUN_ID for x in [rc["precheck_run_id"], rc["phase1_run_id"], rc["task_run_id"], rc["guard_run_id"], rc["v1_final_run_id"]])
    tns_ok = all(x == TASK_NAME for x in [rc["task_name_phase1"], rc["task_name_task"], rc["task_name_guard"], rc["task_name_v1"]])
    rc["run_ids_match"] = ids_ok; rc["task_names_match"] = tns_ok
    r["run_consistency"] = rc

    gsteps = {}
    if isinstance(guard, dict):
        for s in guard.get("steps", []): gsteps[s.get("step")] = s
    def gdet(name):
        d = gsteps.get(name, {}).get("detail")
        return d if isinstance(d, dict) else {}

    # ---------- condition 1: independent identity re-derivation
    FIELDS = ["name", "display_name", "instance_id", "direction", "action", "enabled", "profile", "program", "program_sha256"]
    expv = {k: (exp or {}).get(k) for k in FIELDS}
    actual = gdet("pre_delete_precheck").get("actual") if isinstance(gdet("pre_delete_precheck").get("actual"), dict) else {}
    field_eq = {k: (k in actual and actual.get(k) == expv.get(k)) for k in FIELDS}
    load_d = gdet("load_expected_object")
    load_eq = {k: (load_d.get(k) == expv.get(k)) for k in FIELDS}
    anchor_sha = None
    if present["phase1/expected_object.json"] and present["phase1/expected_object.sha256"]:
        anc = open(lp("phase1/expected_object.sha256"), encoding="utf-8-sig").read().split()
        anchor_sha = anc[0].lower() if anc else None
    anchor_ok = bool(anchor_sha and anchor_sha == sha256_file(lp("phase1/expected_object.json")) and load_d.get("sha256") == anchor_sha)
    guard_system = bool(isinstance(guard, dict) and guard.get("run_as") == "NT AUTHORITY\\SYSTEM"
                        and gdet("identity").get("identity") == "NT AUTHORITY\\SYSTEM")
    guard_pass = bool(isinstance(guard, dict) and guard.get("result") == "PASS")
    precheck_ok = bool((pre or {}).get("overall") == "PASS")
    cond1 = bool(guard_system and guard_pass and precheck_ok and all(field_eq.values()) and all(load_eq.values())
                 and anchor_ok and ids_ok and tns_ok)
    r["condition_details"] = {"1": {"field_eq": field_eq, "load_eq": load_eq, "anchor_ok": anchor_ok,
                                    "guard_system": guard_system, "guard_pass": guard_pass, "precheck_overall_pass": precheck_ok}}

    # ---------- condition 2: delete semantics
    dd = gdet("delete")
    dname = dd.get("name"); dcmd = dd.get("command")
    cmd_expected = "Remove-NetFirewallRule -Name <expected GUID> -PolicyStore PersistentStore"
    cmd_ok = bool(dcmd == cmd_expected)
    name_ok = bool(dname == expv.get("name"))
    post_probes = (post or {}).get("probes", {}) if isinstance(post, dict) else {}
    group_zero = bool(post_probes.get("group_count") == 0 and (post or {}).get("group_zero") is True)
    # guard script sha consistency (phase1 copy == task_verified guard sha)
    p1_steps = {s.get("step"): s for s in (p1 or {}).get("steps", [])} if isinstance(p1, dict) else {}
    tr_steps = {s.get("step"): s for s in (taskr or {}).get("steps", [])} if isinstance(taskr, dict) else {}
    g_sha_phase1 = ((p1_steps.get("copy_guard_script", {}) or {}).get("detail") or {}).get("sha256")
    g_sha_task = ((tr_steps.get("task_verified", {}) or {}).get("detail") or {}).get("guard_sha256")
    guard_sha_consistent = bool(g_sha_phase1 and g_sha_task and g_sha_phase1 == g_sha_task)
    cond2 = bool(gsteps.get("delete", {}).get("ok") is True and name_ok and cmd_ok and group_zero and guard_sha_consistent)
    r["condition_details"]["2"] = {"delete_step_ok": gsteps.get("delete", {}).get("ok"), "name_ok": name_ok, "command": dcmd,
                                   "command_matches_template": cmd_ok, "group_zero_probe": group_zero,
                                   "guard_sha_phase1": g_sha_phase1, "guard_sha_task": g_sha_task, "guard_sha_consistent": guard_sha_consistent}

    # ---------- condition 3: rebuild object set from post snapshot
    rules = (post_snap or {}).get("rules") if isinstance(post_snap, dict) else None
    snap_checks = {"total_rules": len(rules) if isinstance(rules, list) else None,
                   "same_name": None, "same_display": None, "same_instanceid": None,
                   "has_group_field": bool(rules and isinstance(rules[0], dict) and "Group" in rules[0])}
    if isinstance(rules, list):
        snap_checks["same_name"] = sum(1 for x in rules if str(x.get("Name")) == str(expv.get("name")))
        snap_checks["same_display"] = sum(1 for x in rules if str(x.get("DisplayName")) == str(expv.get("display_name")))
        snap_checks["same_instanceid"] = sum(1 for x in rules if str(x.get("InstanceID")) == str(expv.get("instance_id")))
    snap_ok = bool(snap_checks["total_rules"] == 677 and snap_checks["same_name"] == 0 and snap_checks["same_display"] == 0
                   and snap_checks["same_instanceid"] == 0)
    cond3 = bool(gsteps.get("post_delete_checks", {}).get("ok") is True and snap_ok and group_zero
                 and post_probes.get("same_name_count") == 0 and post_probes.get("same_display_count") == 0
                 and post_probes.get("same_instanceid_count") == 0 and (post or {}).get("no_same_name") is True
                 and (post or {}).get("no_same_display") is True and (post or {}).get("no_same_instanceid") is True)
    r["condition_details"]["3"] = {"post_snapshot_rebuild": snap_checks, "snap_ok": snap_ok,
                                   "note": "canonical snapshot schema (7 fields) has no Group; group_count==0 from postcheck probes; snapshot rebuild covers total/Name/DisplayName/InstanceID"}

    # ---------- condition 4: recompute canonical from raw snapshots + profiles from raw data
    c4 = {"baseline_recomputed": None, "post_recomputed": None, "profiles_equal": None, "error": None}
    try:
        b = _canonical_from_snapshot(lp("pre/baseline_snapshot.json")) if present["pre/baseline_snapshot.json"] else None
        p = _canonical_from_snapshot(lp("post/post_snapshot.json")) if present["post/post_snapshot.json"] else None
        c4["baseline_recomputed"] = b; c4["post_recomputed"] = p
        base_ok = bool(b and b["count"] == 677 and b["canonical_status"] == "OK" and b["base_hash"] == BASELINE_BASE
                       and b["filter_hash"] == BASELINE_FILTER and b["full_hash"] == BASELINE_FULL)
        post_ok = bool(p and p["count"] == 677 and p["canonical_status"] == "OK" and p["base_hash"] == BASELINE_BASE
                       and p["filter_hash"] == BASELINE_FILTER and p["full_hash"] == BASELINE_FULL)
        c4["baseline_ok"] = base_ok; c4["post_ok"] = post_ok
        c4["post_equals_baseline"] = bool(b and p and b == p)
    except Exception as e:
        base_ok = post_ok = False; c4["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
    # profiles: pre/profiles.json vs guard post_delete_checks.detail.profiles_after (raw post profiles captured by guard)
    prof_ok = False; prof_note = None
    try:
        pre_prof = jload(lp("pre/profiles.json")) if present["pre/profiles.json"] else None
        pa = gdet("post_delete_checks").get("profiles_after")
        post_prof = json.loads(pa) if isinstance(pa, str) else pa
        prof_ok = bool(pre_prof is not None and post_prof is not None and pre_prof == post_prof)
        c4["profiles_pre"] = pre_prof; c4["profiles_post_source"] = "guard_result.post_delete_checks.detail.profiles_after"
        prof_note = "pre/profiles.json vs guard_result.post_delete_checks.detail.profiles_after (raw post profiles)"
    except Exception as e:
        c4["profiles_error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
    c4["profiles_equal"] = prof_ok; c4["profiles_note"] = prof_note
    # consistency with postcheck_result summary
    pc_canon = (post or {}).get("canonical", {}) if isinstance(post, dict) else {}
    c4["postcheck_summary_consistent"] = bool(c4.get("post_recomputed") and pc_canon.get("full_hash") == c4["post_recomputed"].get("full_hash"))
    cond4 = bool(base_ok and post_ok and c4.get("post_equals_baseline") and prof_ok)
    r["condition_details"]["4"] = c4

    # ---------- condition 5: same-run cleanup with event uniqueness + timing cross-check
    lines = parse_guard_log(logtxt)
    idx = {"guard_start": [], "guard_result_written": [], "self_unregister": [], "guard_end": []}
    for i, it in enumerate(lines):
        m = it["msg"]
        if m.startswith("guard_start"): idx["guard_start"].append(i)
        elif m.startswith("guard_result_written"): idx["guard_result_written"].append(i)
        elif m == "self_unregister=SUCCESS": idx["self_unregister"].append(i)
        elif m.startswith("guard_end"): idx["guard_end"].append(i)
    unique_events = all(len(v) == 1 for v in idx.values())
    i_start = idx["guard_start"][0] if len(idx["guard_start"]) >= 1 else None
    i_rw = idx["guard_result_written"][0] if len(idx["guard_result_written"]) >= 1 else None
    i_unreg = idx["self_unregister"][0] if len(idx["self_unregister"]) >= 1 else None
    i_end = idx["guard_end"][0] if len(idx["guard_end"]) >= 1 else None
    order_ok = bool(i_start is not None and i_rw is not None and i_unreg is not None and i_end is not None and i_start < i_rw < i_unreg < i_end)
    log_pid = None; log_identity = None
    if i_start is not None:
        mm = re.search(r"pid=(\d+)", lines[i_start]["msg"]); log_pid = mm.group(1) if mm else None
        mi = re.search(r"as=(.+?)(?:\s+pid=|$)", lines[i_start]["msg"]); log_identity = mi.group(1).strip() if mi else None
    pid_match = bool(log_pid is not None and isinstance(guard, dict) and str(guard.get("pid")) == str(log_pid))
    identity_match = bool(log_identity == "NT AUTHORITY\\SYSTEM")
    end_says = bool(i_end is not None and "self_unregister=SUCCESS" in lines[i_end]["msg"] and "result=PASS" in lines[i_end]["msg"])
    t_start = _naive(lines[i_start]["ts"]) if i_start is not None else None
    t_rw = _naive(lines[i_rw]["ts"]) if i_rw is not None else None
    t_unreg = _naive(lines[i_unreg]["ts"]) if i_unreg is not None else None
    t_end = _naive(lines[i_end]["ts"]) if i_end is not None else None
    t_post = _naive((post or {}).get("postcheck_at")) if isinstance(post, dict) else None
    t_task_start = None
    if isinstance(taskr, dict):
        for s in taskr.get("steps", []):
            if s.get("step") == "explicit_start" and isinstance(s.get("detail"), dict):
                t_task_start = _naive(s["detail"].get("started_at"))
    t_guard_started = _naive((guard or {}).get("started")) if isinstance(guard, dict) else None
    t_guard_ended = _naive((guard or {}).get("ended")) if isinstance(guard, dict) else None
    timing_checks = {
        "task_start_le_guard_start": bool(t_task_start and t_start and t_task_start <= t_start),
        "task_start_le_guard_started": bool(t_task_start and t_guard_started and t_task_start <= t_guard_started),
        "guard_ended_ge_result_written": bool(t_guard_ended and t_rw and t_guard_ended >= t_rw),
        "guard_started_le_log_start": bool(t_guard_started and t_start and t_guard_started <= t_start),
        "log_start_le_result_written": bool(t_start and t_rw and t_start <= t_rw),
        "result_written_le_unregister": bool(t_rw and t_unreg and t_rw <= t_unreg),
        "unregister_le_guard_end": bool(t_unreg and t_end and t_unreg <= t_end),
        "guard_ended_le_guard_end": bool(t_guard_ended and t_end and t_guard_ended <= t_end),
        "guard_end_le_postcheck": bool(t_end and t_post and t_end <= t_post),
    }
    timing_ok = all(timing_checks.values())
    task_gone = bool(post_probes.get("task_exists") is False and (post or {}).get("task_gone") is True)
    bp_zero = bool(post_probes.get("benchpilot_task_count") == 0 and (post or {}).get("benchpilot_zero") is True)
    cond5 = bool(unique_events and pid_match and identity_match and order_ok and end_says and timing_ok and task_gone and bp_zero
                 and ids_ok and tns_ok)
    r["condition_details"]["5"] = {
        "event_counts": {k: len(v) for k, v in idx.items()}, "unique_events": unique_events,
        "guard_log_pid": log_pid, "guard_result_pid": (guard or {}).get("pid") if isinstance(guard, dict) else None,
        "pid_match": pid_match, "identity_match": identity_match, "log_order_ok": order_ok,
        "guard_end_line": lines[i_end]["msg"] if i_end is not None else None,
        "timing_checks": timing_checks, "timing_ok": timing_ok,
        "times": {"task_start": str(t_task_start), "guard_started": str(t_guard_started), "log_start": str(t_start),
                  "result_written": str(t_rw), "self_unregister": str(t_unreg), "guard_ended": str(t_guard_ended),
                  "guard_end": str(t_end), "postcheck": str(t_post)},
        "task_gone": task_gone, "benchpilot_zero": bp_zero,
    }

    # ---------- condition 8: strict manifest + v1 preserved
    v1_preserved = bool(isinstance(v1, dict) and v1.get("run_acceptance") == "FAIL")
    cond8 = bool(man.get("all_ok") is True and all(present.values()) and v1_preserved)
    r["condition_details"]["8"] = {"manifest_all_ok": man.get("all_ok"), "required_files_present": all(present.values()),
                                   "v1_original_fail_preserved": v1_preserved, "manifest_checks": {k: man.get(k) for k in
                                   ["rows", "unique_paths", "duplicates", "path_set_matches_expected", "missing_paths", "extra_paths",
                                    "unparsed_lines", "missing_files", "mismatch", "companion_matches_manifest",
                                    "manifest_sha_matches_known_v1", "v1_final_matches_known"]}}

    r["conditions"] = {"1_target_identity_check": cond1, "2_deletion_action": cond2, "3_post_object_set": cond3,
                       "4_integrity_check": cond4, "5_task_cleanup": cond5, "8_evidence_complete": cond8}
    return r

def build_final(ev_result, ev_dir):
    v1_path = os.path.join(ev_dir, "final", "final_result.json")
    cond = dict(ev_result["conditions"]); cond["6_final_result_write"] = False; cond["7_readback_hash"] = False
    return {
        "run_id": RUN_ID, "task_name": TASK_NAME, "evaluator": "evaluator_v2_1.py",
        "assessment_type": "reassessment_of_original_run_evidence_v2.1 (no rerun; original v1 evidence unmodified)",
        "evaluated_at": ev_result.get("evaluated_at"),
        "based_on": {"evidence_dir": ev_dir, "v1_manifest_sha256": ev_result.get("manifest_verification", {}).get("manifest_sha256"),
                     "v1_final_result_sha256": sha256_file(v1_path) if os.path.exists(v1_path) else None},
        "v1_reference": {"run_acceptance": "FAIL", "note": "original v1 FAIL is permanently preserved (final_result.v1.json); not overwritten"},
        "conditions": cond,
        "condition_details": ev_result.get("condition_details"),
        "run_consistency": ev_result.get("run_consistency"),
        "manifest_verification": ev_result.get("manifest_verification"),
        "run_acceptance": "FAIL",
        "status_note": "v2.1 reassessment result; final D1 run acceptance is PENDING independent review (GPT)",
    }

def verify_sidecar(out_dir):
    fp = os.path.join(out_dir, "final_result.v2.1.json"); sp = os.path.join(out_dir, "final_result.v2.1.sha256")
    if not (os.path.exists(fp) and os.path.exists(sp)): return {"ok": False, "reason": "missing file/sidecar"}
    side = open(sp, encoding="utf-8").read().split()
    if not side: return {"ok": False, "reason": "empty sidecar"}
    cur = sha256_file(fp)
    return {"ok": side[0].lower() == cur, "sidecar_sha256": side[0].lower(), "file_sha256": cur}

def write_and_finalize(out_dir, final):
    os.makedirs(out_dir, exist_ok=True)
    fp = os.path.join(out_dir, "final_result.v2.1.json"); sp = os.path.join(out_dir, "final_result.v2.1.sha256")
    attempts = 0
    for attempt in range(6):
        attempts = attempt + 1
        with open(fp, "w", encoding="utf-8") as f: json.dump(final, f, ensure_ascii=False, indent=1)
        try:
            rb = json.load(open(fp, encoding="utf-8")); readable = True
        except Exception:
            rb = None; readable = False
        cur = sha256_file(fp)
        with open(sp, "w", encoding="utf-8") as f: f.write(cur + "  final_result.v2.1.json\n")
        side = open(sp, encoding="utf-8").read().split()[0] if os.path.exists(sp) else None
        cond6 = bool(readable and os.path.getsize(fp) > 0 and isinstance(rb, dict) and rb.get("run_id") == RUN_ID)
        cond7 = bool(readable and rb == final and side == sha256_file(fp))
        if final["conditions"].get("6_final_result_write") == cond6 and final["conditions"].get("7_readback_hash") == cond7:
            break
        final["conditions"]["6_final_result_write"] = cond6
        final["conditions"]["7_readback_hash"] = cond7
        final["run_acceptance"] = "PASS" if all(final["conditions"].values()) else "FAIL"
    ver = verify_sidecar(out_dir)
    rb = json.load(open(fp, encoding="utf-8"))
    return {"attempts": attempts, "final_file": fp, "sidecar_file": sp, "final_sha256": ver.get("file_sha256"),
            "sidecar_sha256": ver.get("sidecar_sha256"), "sidecar_matches_file": ver.get("ok"),
            "readback_equals_final": rb == final, "run_acceptance": final.get("run_acceptance")}

def main(argv):
    ev_dir = argv[1] if len(argv) > 1 else DEFAULT_EV
    out_dir = argv[2] if len(argv) > 2 else DEFAULT_OUT
    ev = evaluate(ev_dir)
    final = build_final(ev, ev_dir)
    w = write_and_finalize(out_dir, final)
    reas = {
        "run_id": RUN_ID, "task_name": TASK_NAME, "evaluator": "evaluator_v2_1.py",
        "reassessment_at": datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
        "purpose": "D1-1500 evaluator v2.1 (per GPT建议66) — independent re-derivation of conditions 1-5,8; no rerun",
        "input_evidence_dir": ev_dir,
        "v1_manifest_sha256": ev.get("manifest_verification", {}).get("manifest_sha256"),
        "v1_final_result_sha256": sha256_file(os.path.join(ev_dir, "final", "final_result.json")),
        "v1_final_result_run_acceptance": "FAIL",
        "v2_1_changes_vs_v2": [
            "cond 8 strict: exactly 23 expected unique paths, every table line parseable, no dup/missing; external baselines KNOWN_V1_MANIFEST_SHA/KNOWN_V1_FINAL_SHA",
            "cond 1: re-compare pre_delete_precheck.detail.actual vs expected_object (9 fields) + load_expected_object vs expected",
            "cond 2: delete command template + name + guard sha consistency",
            "cond 3: rebuild object set from post/post_snapshot.json (total/Name/DisplayName/InstanceID)",
            "cond 4: recompute canonical from pre/baseline_snapshot.json & post/post_snapshot.json via phasea_lib; profiles from pre/profiles.json vs guard profiles_after",
            "cond 5: event uniqueness + timing cross-checks (task start/guard started/log/result/unregister/end/postcheck)",
            "tests: cover cond1 field mismatch, cond2 name/command, cond3 snapshot rebuild, cond4 snapshot/profile mismatch, cond5 same-PID cross-run timing/duplicate/missing events, cond8 manifest shrink/dup/missing/unparseable, v1-missing must fail",
        ],
        "conditions": final.get("conditions"), "write_verification": w,
        "inputs_unmodified": True, "no_rerun": True, "no_dummy_created": True, "no_system_task_registered_or_started": True,
    }
    with open(os.path.join(out_dir, "reassessment.v2.1.json"), "w", encoding="utf-8") as f:
        json.dump(reas, f, ensure_ascii=False, indent=1)
    print(json.dumps({"conditions": final.get("conditions"), "run_acceptance": final.get("run_acceptance"), "write": w}, ensure_ascii=False, indent=1))
    return 0 if final.get("run_acceptance") == "PASS" else 2

if __name__ == "__main__":
    sys.exit(main(sys.argv))
