"""
Test CLI v4.0: positional target, --exploit smart/list, --postexploit,
profile, alias, dan resolve_target.
"""

import unittest

import webpentest as wp


class TestCliArgs(unittest.TestCase):
    def parse(self, argv):
        return wp.build_parser().parse_args(argv)

    # ── Target ────────────────────────────────────────────────────────────
    def test_positional_target(self):
        args = self.parse(["pnc.ac.id", "--recon"])
        self.assertEqual(args.target, "pnc.ac.id")
        self.assertIsNone(args.url)
        self.assertTrue(args.recon)

    def test_legacy_url_flag(self):
        args = self.parse(["-u", "http://target.local", "--all"])
        self.assertEqual(args.url, "http://target.local")
        self.assertIsNone(args.target)
        self.assertTrue(args.all)

    def test_resolve_target_localhost_uses_http(self):
        args = self.parse(["127.0.0.1:8899", "--recon"])
        self.assertEqual(wp.resolve_target("127.0.0.1:8899", args), "http://127.0.0.1:8899")
        self.assertEqual(wp.resolve_target("localhost:8899/x", args), "http://localhost:8899/x")

    def test_resolve_target_force_scheme(self):
        args = self.parse(["example.test", "--https", "--recon"])
        self.assertEqual(wp.resolve_target("example.test", args), "https://example.test")
        args = self.parse(["example.test", "--http", "--recon"])
        self.assertEqual(wp.resolve_target("example.test", args), "http://example.test")

    # ── Exploit flags ─────────────────────────────────────────────────────
    def test_exploit_default_none(self):
        args = self.parse(["target.local", "--auto"])
        self.assertIsNone(args.exploit)

    def test_exploit_bare_means_smart_all(self):
        args = self.parse(["target.local", "--exploit"])
        self.assertEqual(args.exploit, "all")
        self.assertFalse(args.force_exploit)

    def test_exploit_list(self):
        args = self.parse(["target.local", "--exploit", "sqli,xss"])
        self.assertEqual(args.exploit, "sqli,xss")

    def test_force_exploit(self):
        args = self.parse(["target.local", "--exploit", "--force-exploit"])
        self.assertTrue(args.force_exploit)

    def test_full_exploit_flag(self):
        args = self.parse(["target.local", "--full-exploit"])
        self.assertTrue(args.full_exploit)

    # ── Post-exploit ──────────────────────────────────────────────────────
    def test_postexploit_absent_vs_empty_vs_list(self):
        self.assertIsNone(self.parse(["t.local"]).postexploit)
        self.assertEqual(self.parse(["t.local", "--postexploit"]).postexploit, [])
        self.assertEqual(
            self.parse(["t.local", "--postexploit", "privesc", "exfil"]).postexploit,
            ["privesc", "exfil"],
        )

    # ── Recon ─────────────────────────────────────────────────────────────
    def test_recon_flags(self):
        args = self.parse(["t.local", "--recon"])
        self.assertFalse(args.no_subdomain)
        self.assertFalse(args.subdomain)
        self.assertTrue(self.parse(["t.local", "--recon", "--no-subdomain"]).no_subdomain)

    # ── Profile ───────────────────────────────────────────────────────────
    def test_profile_quick_applied(self):
        args = self.parse(["t.local", "--profile", "quick"])
        wp.apply_profile(args)
        self.assertTrue(args.auto)
        self.assertTrue(args.no_time_based)
        self.assertEqual(args.crawl_pages, 15)

    def test_profile_does_not_override_explicit(self):
        args = self.parse(["t.local", "--profile", "quick", "--crawl-pages", "99"])
        wp.apply_profile(args)
        self.assertEqual(args.crawl_pages, 99)

    def test_profile_stealth_sets_stealth(self):
        args = self.parse(["t.local", "--profile", "stealth"])
        wp.apply_profile(args)
        self.assertTrue(args.auto)
        self.assertEqual(args.stealth, "medium")

    # ── New options ───────────────────────────────────────────────────────
    def test_new_flags_parse(self):
        args = self.parse([
            "t.local", "--auto", "--no-chain", "--no-param-hunter", "--browser-xss",
            "--cookies-a", "a=1", "--cookies-b", "b=2", "--rps", "5", "--csrf",
            "--cookie-file", "c.txt", "--bearer", "tok", "--header", "X-A: 1",
            "--format", "sarif", "jsonl", "--diff", "old.json", "--quiet", "--no-color",
            "--oob-url", "http://127.0.0.1:9000/oob",
        ])
        self.assertTrue(args.no_chain)
        self.assertTrue(args.no_param_hunter)
        self.assertTrue(args.browser_xss)
        self.assertEqual(args.cookies_a, "a=1")
        self.assertEqual(args.cookies_b, "b=2")
        self.assertEqual(args.rps, 5.0)
        self.assertTrue(args.csrf)
        self.assertEqual(args.cookie_file, "c.txt")
        self.assertEqual(args.bearer, "tok")
        self.assertEqual(args.header, ["X-A: 1"])
        self.assertEqual(args.format, ["sarif", "jsonl"])
        self.assertEqual(args.diff, "old.json")
        self.assertTrue(args.quiet)
        self.assertTrue(args.no_color)
        self.assertEqual(args.oob_url, "http://127.0.0.1:9000/oob")

    def test_profile_choices(self):
        for p in ("quick", "full", "stealth", "bughunt"):
            self.assertEqual(self.parse(["t.local", "--profile", p]).profile, p)

    # ── Recon: --recon masuk subdomain, --all konservatif ──────────────────
    def _modules_for(self, argv):
        captured = {}

        def fake_parallel(phase_name, phase_color, modules_map, modules_to_run, *a, **k):
            captured["modules"] = list(modules_to_run)

        original = wp._run_phase_parallel
        wp._run_phase_parallel = fake_parallel
        try:
            args = self.parse(argv)
            wp.run_recon_phase("http://t.local", None, args)
        finally:
            wp._run_phase_parallel = original
        return captured["modules"]

    def test_recon_includes_subdomain(self):
        mods = self._modules_for(["t.local", "--recon"])
        self.assertIn("subdomain", mods)

    def test_recon_no_subdomain_flag(self):
        mods = self._modules_for(["t.local", "--recon", "--no-subdomain"])
        self.assertNotIn("subdomain", mods)

    def test_all_is_conservative(self):
        mods = self._modules_for(["t.local", "--all"])
        self.assertNotIn("subdomain", mods)
        mods = self._modules_for(["t.local", "--all", "--subdomain"])
        self.assertIn("subdomain", mods)


if __name__ == "__main__":
    unittest.main()
