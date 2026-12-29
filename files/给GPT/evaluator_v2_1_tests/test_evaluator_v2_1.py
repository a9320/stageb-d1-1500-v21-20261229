# -*- coding: utf-8 -*-
"""Offline regression tests for evaluator_v2_1 (per GPT建议66 test gaps; mutations on temp copies only)."""
import os, sys, json, shutil, tempfile, hashlib, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
V21 = os.path.dirname(HERE)
sys.path.insert(0, V21)
import evaluator_v2_1 as E

EV = E.DEFAULT_EV
COND = ["1_target_identity_check", "2_deletion_action", "3_post_object_set", "4_integrity_check",
        "5_task_cleanup", "6_final_result_write", "7_readback_hash", "8_evidence_complete"]

def _sha(p):
    with open(p, "rb") as f: return hashlib.sha256(f.read()).hexdigest()

class TestRealEvidence(unittest.TestCase):
    def test_real_1500_v2_1_all_pass_and_sidecar(self):
        ev = E.evaluate(EV)
        for k in ["1_target_identity_check", "2_deletion_action", "3_post_object_set", "4_integrity_check", "5_task_cleanup", "8_evidence_complete"]:
            self.assertTrue(ev["conditions"][k], k)
        final = E.build_final(ev, EV)
        out = tempfile.mkdtemp()
        w = E.write_and_finalize(out, final)
        self.assertTrue(w["sidecar_matches_file"], w); self.assertTrue(w["readback_equals_final"], w)
        for k in COND: self.assertTrue(final["conditions"][k], k)
        self.assertEqual(final["run_acceptance"], "PASS")
        self.assertTrue(E.verify_sidecar(out)["ok"])

    def test_v1_final_result_preserved(self):
        v1_copy = os.path.join(V21, "final_result.v1.json")
        v1_orig = os.path.join(EV, "final", "final_result.json")
        self.assertTrue(os.path.exists(v1_copy), "final_result.v1.json missing")
        self.assertEqual(_sha(v1_copy), _sha(v1_orig))
        self.assertEqual(_sha(v1_copy), E.KNOWN_V1_FINAL_SHA)
        d = json.load(open(v1_copy, encoding="utf-8-sig"))
        self.assertEqual(d.get("run_acceptance"), "FAIL")

class TestMutations(unittest.TestCase):
    def _mutate(self, fn):
        d = tempfile.mkdtemp(); ev = os.path.join(d, "ev")
        shutil.copytree(EV, ev); fn(ev); return ev

    def _jedit(self, path, fn):
        d = json.load(open(path, encoding="utf-8-sig")); fn(d)
        json.dump(d, open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=1)

    # ---- condition 1: independent field re-derivation
    def test_cond1_expected_program_sha_mismatch(self):
        def f(ev):
            p = os.path.join(ev, "phase1", "expected_object.json")
            self._jedit(p, lambda d: d.__setitem__("program_sha256", "0" * 64))
            # re-sign anchor so only field re-derivation catches it
            s = _sha(p)
            open(os.path.join(ev, "phase1", "expected_object.sha256"), "w", encoding="utf-8").write(s + "  expected_object.json\n")
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["1_target_identity_check"])

    def test_cond1_guard_actual_direction_mismatch(self):
        def f(ev):
            p = os.path.join(ev, "guard", "guard_result.json")
            def fn(d):
                for s in d["steps"]:
                    if s["step"] == "pre_delete_precheck":
                        s["detail"]["actual"]["direction"] = "Inbound"
            self._jedit(p, fn)
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["1_target_identity_check"])

    # ---- condition 2: delete semantics
    def test_cond2_delete_name_wrong(self):
        def f(ev):
            p = os.path.join(ev, "guard", "guard_result.json")
            def fn(d):
                for s in d["steps"]:
                    if s["step"] == "delete": s["detail"]["name"] = "{00000000-0000-0000-0000-000000000000}"
            self._jedit(p, fn)
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["2_deletion_action"])

    def test_cond2_delete_command_wrong_policystore(self):
        def f(ev):
            p = os.path.join(ev, "guard", "guard_result.json")
            def fn(d):
                for s in d["steps"]:
                    if s["step"] == "delete": s["detail"]["command"] = "Remove-NetFirewallRule -Name <expected GUID>"
            self._jedit(p, fn)
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["2_deletion_action"])

    # ---- condition 3: snapshot rebuild conflicts with summary
    def test_cond3_post_snapshot_still_has_target_while_summary_zero(self):
        def f(ev):
            p = os.path.join(ev, "post", "post_snapshot.json")
            d = json.load(open(p, encoding="utf-8-sig"))
            exp = json.load(open(os.path.join(ev, "phase1", "expected_object.json"), encoding="utf-8-sig"))
            r0 = dict(d["rules"][0]); r0["Name"] = exp["name"]; r0["DisplayName"] = exp["display_name"]; r0["InstanceID"] = exp["instance_id"]
            d["rules"].append(r0)
            json.dump(d, open(p, "w", encoding="utf-8"), ensure_ascii=False)
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["3_post_object_set"])

    # ---- condition 4: raw snapshot / profiles recompute
    def test_cond4_post_snapshot_tampered_canonical_mismatch(self):
        def f(ev):
            p = os.path.join(ev, "post", "post_snapshot.json")
            d = json.load(open(p, encoding="utf-8-sig"))
            d0 = d["rules"][0]
            d0["Direction"]["str"] = "Inbound" if str(d0["Direction"]["str"]) == "Outbound" else "Outbound"
            json.dump(d, open(p, "w", encoding="utf-8"), ensure_ascii=False)
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["4_integrity_check"])

    def test_cond4_pre_profiles_mismatch(self):
        def f(ev):
            p = os.path.join(ev, "pre", "profiles.json")
            d = json.load(open(p, encoding="utf-8-sig"))
            d[0]["Enabled"] = 0
            json.dump(d, open(p, "w", encoding="utf-8"), ensure_ascii=False)
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["4_integrity_check"])

    def test_cond4_guard_profiles_after_mismatch(self):
        def f(ev):
            p = os.path.join(ev, "guard", "guard_result.json")
            def fn(d):
                for s in d["steps"]:
                    if s["step"] == "post_delete_checks":
                        pa = json.loads(s["detail"]["profiles_after"]); pa[0]["Enabled"] = 0
                        s["detail"]["profiles_after"] = json.dumps(pa)
            self._jedit(p, fn)
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["4_integrity_check"])

    # ---- condition 5: same-PID cross-run / duplicates / missing / bad ts
    def test_cond5_same_pid_but_other_run_timeline(self):
        def f(ev):
            p = os.path.join(ev, "guard", "guard_result.json")
            self._jedit(p, lambda d: (d.__setitem__("started", "2026-12-29T13:00:00.000+08:00"), d.__setitem__("ended", "2026-12-29T13:00:07.000+08:00")))
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["5_task_cleanup"])

    def test_cond5_duplicate_event(self):
        def f(ev):
            p = os.path.join(ev, "guard", "guard_log.txt")
            lines = open(p, encoding="utf-8-sig").read().splitlines()
            iu = [i for i, l in enumerate(lines) if l.endswith(" self_unregister=SUCCESS")][0]
            lines.insert(iu + 1, lines[iu])
            open(p, "w", encoding="utf-8-sig").write("\n".join(lines) + "\n")
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["5_task_cleanup"])

    def test_cond5_missing_guard_end(self):
        def f(ev):
            p = os.path.join(ev, "guard", "guard_log.txt")
            lines = [l for l in open(p, encoding="utf-8-sig").read().splitlines() if "guard_end" not in l]
            open(p, "w", encoding="utf-8-sig").write("\n".join(lines) + "\n")
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["5_task_cleanup"])

    def test_cond5_unparseable_timestamp(self):
        def f(ev):
            p = os.path.join(ev, "guard", "guard_log.txt")
            lines = open(p, encoding="utf-8-sig").read().splitlines()
            for i, l in enumerate(lines):
                if "guard_start" in l:
                    lines[i] = "XXXX " + l.split(" ", 1)[1]
                    break
            open(p, "w", encoding="utf-8-sig").write("\n".join(lines) + "\n")
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["5_task_cleanup"])

    # ---- condition 8: strict manifest
    def _rewrite_manifest(self, ev, lines_fn):
        mp = os.path.join(ev, "MANIFEST.sha256"); cp = os.path.join(ev, "MANIFEST.sha256.sha256")
        txt = open(mp, encoding="utf-8").read()
        new = lines_fn(txt)
        open(mp, "w", encoding="utf-8").write(new)
        s = _sha(mp)
        open(cp, "w", encoding="utf-8").write(s + "  MANIFEST.sha256\n")

    def test_cond8_manifest_shrunk_to_one_row(self):
        def f(ev):
            def lf(txt):
                ls = txt.splitlines()
                rows = [l for l in ls if E.ROW_RE.match(l)]
                head = ls[:[i for i, l in enumerate(ls) if l.startswith("|---|---|")][0] + 1]
                return "\n".join(head + [rows[0]]) + "\n"
            self._rewrite_manifest(ev, lf)
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["8_evidence_complete"])

    def test_cond8_manifest_duplicate_path(self):
        def f(ev):
            def lf(txt):
                ls = txt.splitlines(); rows = [l for l in ls if E.ROW_RE.match(l)]
                rows[-1] = rows[0]
                head = ls[:[i for i, l in enumerate(ls) if l.startswith("|---|---|")][0] + 1]
                return "\n".join(head + rows) + "\n"
            self._rewrite_manifest(ev, lf)
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["8_evidence_complete"])

    def test_cond8_manifest_missing_path(self):
        def f(ev):
            def lf(txt):
                ls = txt.splitlines(); rows = [l for l in ls if E.ROW_RE.match(l)]
                head = ls[:[i for i, l in enumerate(ls) if l.startswith("|---|---|")][0] + 1]
                return "\n".join(head + rows[:-1]) + "\n"
            self._rewrite_manifest(ev, lf)
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["8_evidence_complete"])

    def test_cond8_manifest_unparseable_line(self):
        def f(ev):
            def lf(txt):
                return txt + "| `x` | `bad` |\n"
            self._rewrite_manifest(ev, lf)
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["8_evidence_complete"])

    def test_cond8_manifest_not_known_baseline(self):
        def f(ev):
            def lf(txt):
                return txt.replace("# MANIFEST · D1 证据目录", "# MANIFEST(modified) · D1 证据目录", 1)
            self._rewrite_manifest(ev, lf)
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["8_evidence_complete"])

    def test_cond8_v1_fail_overwritten_detected(self):
        def f(ev):
            p = os.path.join(ev, "final", "final_result.json")
            self._jedit(p, lambda d: d.__setitem__("run_acceptance", "PASS"))
        c = E.evaluate(self._mutate(f))["conditions"]
        self.assertFalse(c["8_evidence_complete"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
