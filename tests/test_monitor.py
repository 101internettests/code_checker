import json
import logging
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import requests

import run_check as monitor
from run_check import request_with_timing
import send_report
from landing_policy import Hop, ResponseFacts, RouteRule, evaluate, parse_rules

SITE = "example.org"
A = "https://a.example.org/"
B = "https://b.example.org/"
TARGET = B + "landing?p=1"


class CommandResult(unittest.TestCase):
    def test_exit_code_tracks_completed_monitor_result(self):
        for result, code in ((True, 0), (False, 1), (None, 1)):
            with self.subTest(result=result), patch.object(monitor, "main", return_value=result) as run:
                self.assertEqual(monitor.cli(), code)
                run.assert_called_once_with()


def facts(url=A, status=200, error=None, text="page", **kwargs):
    return ResponseFacts(url, url, status, 10, error, text, **kwargs)


def response(url, code, location=None):
    r = requests.Response()
    r.url = url
    r.status_code = code
    r._content = b"OK"
    if location:
        r.headers["Location"] = location
    return r


class RetiredLandingTests(unittest.TestCase):
    def test_registry_excludes_only_retired_hosts_and_subdomains(self):
        from unittest.mock import patch
        keep = ["https://beeline-home-online.ru/", "https://beeline-internet.online/",
                "https://other-rt-internet.online/", "https://rt-internet.online.example.org/",
                "https://example.org/rt-internet.online", "https://rtk-home.ru/"]
        removed = [f"https://{prefix}{host}/moskva?city=1" for host in monitor.RETIRED_HOSTS
                   for prefix in ("", "region.", "www.city.")]
        removed.append("http://RTK-INTERNET.ONLINE.:8080/test")
        with patch.object(monitor.pd, "read_excel", return_value=monitor.pd.DataFrame({"url": keep + removed})):
            self.assertEqual(monitor.read_url_list(__file__, "URL"), keep)


class PolicyTests(unittest.TestCase):
    def test_status_and_content(self):
        for status, kind in [(200, "ok"), (201, "other"), (204, "other"), (206, "other"),
                             (302, "other"), (404, "http_404"), (503, "http_5xx")]:
            with self.subTest(status=status):
                self.assertEqual(evaluate(facts(status=status)).kind, kind)
        self.assertEqual(evaluate(facts(text="Fatal ERROR"), markers=["fatal error"]).kind,
                         "content_error")
        self.assertEqual(evaluate(facts(verified=False)).kind, "tls")

    def test_contract(self):
        rule = RouteRule(301, TARGET)
        self.assertEqual(evaluate(facts(), rule).reason, "missing_step=1")
        self.assertTrue(evaluate(facts(), RouteRule(301, TARGET, required=False)).ok)
        for code, dest, expected in [(301, TARGET, "OK"), (302, TARGET, "actual=302"),
                                     (301, TARGET[:-1] + "2", "wrong_final_url"),
                                     (301, A, "wrong_final_url")]:
            actual = ResponseFacts(A, dest, 200, 1, history=(Hop(code, A, dest),))
            self.assertIn(expected, evaluate(actual, rule).reason)

    def test_get_history_one_request_two_steps(self):
        final = response(TARGET, 200)
        final.history = [response(A, 302, "/next"), response(A + "next", 301, TARGET)]
        with patch.object(requests, "get", return_value=final) as get:
            result = monitor.request_with_timing(A, 1)
        get.assert_called_once_with(A, timeout=1, allow_redirects=True, verify=True, proxies=None)
        self.assertEqual(result.history[0], Hop(302, A, A + "next"))
        self.assertEqual(result.history[1], Hop(301, A + "next", TARGET))
        self.assertTrue(evaluate(result, RouteRule(301, TARGET, step=2)).ok)
        self.assertEqual(evaluate(result, RouteRule(301, TARGET, step=3)).kind, "redirect")

    def test_loop_and_transport(self):
        for exc, expected in [(requests.TooManyRedirects(response=response(A, 301)), "REDIRECT_LOOP"),
                              (requests.exceptions.SSLError(), "SSL_ERROR"),
                              (requests.exceptions.ProxyError(), "PROXY_ERROR"),
                              (requests.ConnectionError("getaddrinfo failed"), "DNS_ERROR"),
                              (requests.Timeout(), "timeout")]:
            with patch.object(requests, "get", side_effect=exc):
                result = monitor.request_with_timing(A, 1)
                self.assertEqual(result.error, expected)
                self.assertFalse(evaluate(result).ok)

    def test_invalid_and_duplicate_rules(self):
        row = {"url": A, "final_url": TARGET, "code": 301, "parameters": "exact"}
        self.assertEqual(parse_rules([row]), ({A: RouteRule(301, TARGET)}, []))
        for bad in [dict(row, code=200), dict(row, step=0), dict(row, parameters="ignore"),
                    dict(row, final_url=""), {"url": A}]:
            rules, issues = parse_rules([bad])
            self.assertEqual(rules, {})
            self.assertTrue(issues)
        self.assertFalse(parse_rules([row, row])[0])


class MonitorTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.cfg = dict(timezone="UTC", timeout_seconds=2, alerts_enabled=True,
                        success_alerts_enabled=False, bot_token="", chat_id="",
                        content_error_substrings=["Fatal error"], urls_file="unused",
                        url_column_name="url",
                        alert_state_file=str(self.root / "alerts.json"),
                        results_file=str(self.root / "pages.jsonl"),
                        stats_file=str(self.root / "stats.json"))
        self.tg = self.mock("send_telegram_message")
        self.get = self.mock("request_with_timing")
        self.ssl = self.mock("check_ssl_valid")
        self.ssl.return_value = (True, None)
        block = patch("requests.sessions.Session.request", side_effect=AssertionError("network"))
        block.start()
        self.addCleanup(block.stop)
        self.addCleanup(logging.disable, logging.root.manager.disable)
        logging.disable(logging.CRITICAL)

    def mock(self, name):
        p = patch.object(monitor, name)
        self.addCleanup(p.stop)
        return p.start()

    def site(self, *results):
        self.get.side_effect = results
        return monitor.run_for_site(SITE, [r.original_url for r in results], self.cfg)

    def records(self):
        return [json.loads(s) for s in Path(self.cfg["results_file"]).read_text("utf-8").splitlines()]

    def proxies(self):
        self.cfg.update(proxies_enabled=True, proxy_urls=["proxy-one", "proxy-two"],
                        proxy_fallback_enabled=True, proxy_direct_percent=0)

    def test_version_is_read_from_response_before_evaluation(self):
        for body, headers, expected in [
            ('<html><script src="/_next/static/main.js"></script>', {}, "Next"),
            ('<html><img src="/wp-content/uploads/1.png"><script>self.__next_f=[]</script>', {}, "Next"),
            ('<HTML><script id="__NEXT_DATA__">', {}, "Next"),
            ('<html>missing', {"X-Powered-By": "Next.js"}, "Next"),
            ('<html>missing', {"Vary": "RSC, Next-Router-State-Tree"}, "Next"),
            ('<html>' + ' ' * 9000 + '/wp-includes/js', {}, "WordPress"),
            ('<html>/wp-content/themes/', {}, "WordPress"),
            ('<rss>/_next/static/</rss>', {}, "unknown"),
            ('<html>404</html>', {}, "unknown"),
        ]:
            with self.subTest(expected=expected):
                r = response(A, 404)
                r._content = body.encode()
                r.headers.update(headers)
                self.assertEqual(monitor.detect_version(r.text, r.headers), expected)
                with patch.object(requests, "get", return_value=r):
                    # setUp mocks request_with_timing; use the imported transport here.
                    self.assertEqual(request_with_timing(A, 1).version, expected)

    def test_next_missing_all_domains_wp_200_no_alert_or_duplicate(self):
        for url in (A + "new?city=1", "https://rtk-home.ru/anapa", "https://city.example.org/page"):
            self.get.reset_mock()
            self.get.side_effect = [facts(url, 404, version="Next"),
                                    facts(url, 404, version="Next"),
                                    facts(url, 200, version="WordPress")]
            self.assertTrue(self.run_main([url]))
            self.assertEqual([c.args[0] for c in self.get.call_args_list], [url] * 3)
            self.assertTrue(all(c.kwargs["verify_ssl"] for c in self.get.call_args_list))
            row = next(r for r in self.records() if r["stage"] == "page")
            self.assertEqual(row["comparison"], "next_404_wp_200")
            self.assertEqual(row["selected"], 2)
            self.assertEqual([r["version"] for r in row["attempts"]], ["Next","Next","WordPress"])
            summary = self.records()[-1]
            self.assertEqual((summary["ok"],summary["failed"],summary["next_404_wp_200"]), (1,0,1))
        self.assertEqual(self.stats()["next_404_wp_200"], 3)
        self.tg.assert_not_called()
        with patch.object(send_report, "STATS_FILE", self.cfg["stats_file"]), \
                patch.object(send_report, "TIMEZONE", "UTC"), patch.object(send_report, "_send_message") as send:
            send_report.send_report()
            self.assertIn("Next 404, WordPress 200: 3", send.call_args.args[0])

    def test_both_404_one_incident_no_false_recovery(self):
        nxt = facts(A, 404, version="Next")
        wp = facts(A, version="WordPress")
        self.get.side_effect = [nxt, facts(A, 404, version="WordPress"), nxt, wp, wp]
        self.assertFalse(self.run_main([A]))
        self.tg.assert_called_once()
        self.assertIn("Next и WordPress", self.tg.call_args.args[2])
        self.assertEqual(self.records()[-1]["failed"], 1)
        self.assertTrue(self.run_main([A]))
        self.tg.assert_called_once()
        self.assertTrue(self.run_main([A]))
        self.assertEqual(self.tg.call_count, 2)
        self.assertIn("восстановлен", self.tg.call_args.args[2])

    def test_wp_unconfirmed_is_incomplete_and_does_not_close_incident(self):
        self.get.return_value = facts(A, 404, version="WordPress")
        self.assertFalse(self.run_main([A]))
        self.get.reset_mock()
        self.get.side_effect = [facts(A, 404, version="Next"), facts(A, version="Next"),
                                facts(A), ResponseFacts(A, B, 200, 1, version="WordPress")] + [
                                    facts(A, 404, version="Next")] * (monitor.WP_ATTEMPTS - 3)
        self.assertFalse(self.run_main([A]))
        self.assertEqual(self.get.call_count, monitor.WP_ATTEMPTS + 1)
        self.tg.assert_called_once()
        summary = self.records()[-1]
        self.assertTrue(summary["incomplete"])
        self.assertEqual((summary["ok"],summary["failed"],summary["wp_unconfirmed"]), (0,0,1))
        self.assertEqual(self.stats()["wp_unconfirmed"], 1)

    def test_wp_confirmation_does_not_hide_transport_or_content_failure(self):
        for reply, expected in [
            (facts(A, 503, version="WordPress"), "http_5xx"),
            (facts(A, 200, version="WordPress", text="Fatal error"), "content_error"),
            (facts(A, None, "timeout"), "timeout"),
            (facts(A, 200, verified=False), "tls"),
        ]:
            self.get.side_effect = [facts(A, 404, version="Next"), reply]
            page = monitor.check_page(A, SITE, self.cfg)
            self.assertEqual(page.result.verdict.kind, expected)
            self.assertEqual(len(page.attempts), 2)

    def test_only_next_404_needs_comparison_and_route_contract_stays_strict(self):
        for reply in (facts(A, 404), facts(A, 404, version="WordPress"),
                      facts(A, 500, version="Next"), facts(A, 200, version="Next"),
                      ResponseFacts(A, B, 404, 1, version="Next")):
            self.get.side_effect = [reply]
            self.assertEqual(len(monitor.check_page(A, SITE, self.cfg).attempts), 1)
        self.cfg["routes"] = {A: RouteRule(301, TARGET)}
        self.get.side_effect = [facts(A, 404, version="Next")]
        self.assertEqual(monitor.check_page(A, SITE, self.cfg).result.verdict.kind, "http_404")

    def test_proxy_order_does_not_mask_wordpress_404(self):
        self.proxies()
        for code in (200, 404):
            self.get.side_effect = [facts(A, 404, version="WordPress"), facts(A, code, version="Next")]
            page = monitor.check_page(A, SITE, self.cfg)
            self.assertEqual(page.result.verdict.kind, "http_404")
        self.get.side_effect = [facts(A, None, "PROXY_ERROR"), facts(A, 404, version="Next"),
                                facts(A, version="WordPress")]
        page = monitor.check_page(A, SITE, self.cfg)
        self.assertEqual([a.path for a in page.attempts], ["proxy-1", "proxy-2", "proxy-2"])
        self.assertEqual(page.comparison, "next_404_wp_200")

    def test_same_page_allows_https_and_trailing_slash_only(self):
        self.assertTrue(monitor.same_page("http://a.example.org/city", A+"city/"))
        for changed in ("http://a.example.org/city", B+"city", A+"other", A+"city?other=1"):
            self.assertFalse(monitor.same_page(A+"city", changed))

    def test_mass_tls_and_recovery(self):
        self.ssl.return_value = (False, "SSL_CERT_ERROR: expired")
        pages = [facts(A + str(i), None, "SSL_ERROR") for i in range(40)]
        result = self.site(*pages, facts(B, None, "SSL_ERROR"))
        self.ssl.assert_called_once_with("a.example.org", timeout=2)
        self.assertEqual(result["num_failed"], 41)
        self.assertEqual(result["ssl_errors"], 1)
        self.assertEqual(self.tg.call_count, 1)
        self.assertIn("41", self.tg.call_args.args[2])
        self.assertEqual(self.get.call_count, 41)
        self.assertTrue(all(c.kwargs["verify_ssl"] for c in self.get.call_args_list))
        self.ssl.return_value = (True, None)
        self.site(facts(B))  # missing affected pages
        self.assertEqual(self.tg.call_count, 1)
        for _ in range(2):
            self.site(*(facts(r.original_url) for r in pages), facts(B))
        self.assertEqual(self.tg.call_count, 2)
        self.assertIn("восстановлен", self.tg.call_args.args[2])

    def test_separate_certificates(self):
        self.cfg["ssl_groups"] = {SITE: {
            "one": {"hosts": ["a.example.org"], "representative": "a.example.org"},
            "two": {"hosts": ["b.example.org"], "representative": "b.example.org"}}}
        self.ssl.side_effect = [(False, "SSL_CERT_EXPIRED: expired"), (True, None)]
        result = self.site(facts(A, None, "SSL_ERROR"), facts(B))
        self.assertEqual(self.ssl.call_count, 2)
        self.assertEqual(result["num_ok"], 1)
        self.assertEqual([r["probe"] for r in self.records() if r["stage"] == "ssl"], ["tls", "ok"])
        self.tg.assert_called_once()

    def test_partial_tls_stable_host(self):
        result = self.site(facts(B, None, "SSL_ERROR"), facts(A))
        self.ssl.assert_called_once_with("a.example.org", timeout=2)
        self.assertEqual(result["ssl_errors"], 1)
        self.assertEqual(result["num_failed"], 1)
        self.assertEqual([r["result"] for r in self.records() if r["stage"] == "page"], ["tls", "ok"])
        self.tg.assert_called_once()

    def test_root_only_probed_once_for_all_paths(self):
        root = "https://example.org/"
        result = self.site(facts(root), facts(root + "one"), facts(root + "two"))
        self.ssl.assert_called_once_with(SITE, timeout=2)
        self.assertEqual(result["ssl_missing"], 0)
        self.assertEqual(result["num_ok"], 3)
        self.assertEqual(self.records()[-1]["host"], SITE)
        self.tg.assert_not_called()

    def test_root_mass_tls_single_incident(self):
        self.ssl.return_value = (False, "SSL_CERT_ERROR: expired")
        root = "https://example.org/"
        result = self.site(*(facts(root + str(i), None, "SSL_ERROR") for i in range(30)))
        self.ssl.assert_called_once_with(SITE, timeout=2)
        self.assertEqual(result["num_failed"], 30)
        self.assertEqual(result["ssl_errors"], 1)
        self.tg.assert_called_once()

    def test_prefer_subdomain_over_apex(self):
        self.site(facts("https://example.org/"), facts(B), facts(A))
        self.ssl.assert_called_once_with("a.example.org", timeout=2)

    def test_no_https_no_probe(self):
        result = self.site(facts("http://example.org/"))
        self.ssl.assert_not_called()
        self.assertEqual(result["ssl_missing"], 0)

    def test_independent_apex_and_subdomain(self):
        path = self.root / "policy.json"
        self.cfg["policy_file"] = str(path)
        for rep in ({}, {"representative": SITE}):
            self.ssl.reset_mock()
            path.write_text(json.dumps({"ssl_groups": {SITE: {
                "apex": {"hosts": [SITE], **rep},
                "other": {"hosts": ["a.example.org"], "representative": "a.example.org"}
            }}}), encoding="utf-8")
            monitor.load_policy(self.cfg)
            result = self.site(facts("https://example.org/"), facts(A))
            self.assertEqual(result["ssl_missing"], 0)
            self.assertEqual([c.args[0] for c in self.ssl.call_args_list], [SITE, "a.example.org"])

    def test_missing_representative(self):
        self.cfg["ssl_groups"] = {SITE: {"one": {"hosts": ["a.example.org", "b.example.org"],
                                               "representative": "b.example.org"}}}
        self.assertEqual(self.site(facts(A))["ssl_missing"], 1)
        self.ssl.assert_not_called()
        self.assertEqual(self.records()[-1]["reason"], "representative_not_in_registry")

    def test_repeat_thresholds_and_probe_failure(self):
        self.ssl.return_value = (False, "SSL_CERT_ERROR: expired")
        for i in range(1, 52):
            self.site(facts())
            self.assertEqual(self.tg.call_count, sum(i >= n for n in [1, 4, 12, 50]))
        self.ssl.return_value = (False, "SSL_CONNECTION_ERROR: timeout")
        self.site(facts())
        self.assertEqual(self.tg.call_count, 4)
        self.ssl.return_value = (True, None)
        self.site(facts())
        self.assertEqual(self.tg.call_count, 5)

    def test_confirmation(self):
        self.proxies()
        for first, second, expected in [
                (facts(status=204), facts(), "ok"),
                (facts(text="Fatal error"), facts(), "ok"),
                (facts(status=500), facts(status=404), "http_404"),
                (facts(status=500), facts(status=None, error="PROXY_ERROR"), "http_5xx"),
                (facts(status=None, error="SSL_ERROR"), facts(), "tls"),
                (facts(status=None, error="timeout"), facts(status=None, error="SSL_ERROR"), "tls")]:
            self.get.reset_mock()
            self.get.side_effect = [first, second]
            page = monitor.check_page(A, SITE, self.cfg)
            self.assertEqual(page.result.verdict.kind, expected)
            self.assertEqual(len(page.attempts), 2)
            self.assertEqual([c.kwargs["proxies"]["https"] for c in self.get.call_args_list],
                             ["proxy-one", "proxy-two"])

    def test_bypass_and_direct(self):
        self.proxies()
        self.cfg["proxy_bypass_domains"] = [SITE]
        self.get.return_value = facts(status=204)
        page = monitor.check_page(A, SITE, self.cfg)
        self.assertEqual([a.path for a in page.attempts], ["direct"])
        self.cfg.update(proxy_bypass_domains=[], proxy_direct_percent=100)
        page = monitor.check_page(A, SITE, self.cfg)
        self.assertEqual([a.path for a in page.attempts], ["direct", "proxy-1"])

    def test_no_false_recovery(self):
        self.site(facts(status=500))
        self.site(facts(status=404))
        self.site(facts(B))
        self.assertEqual(self.tg.call_count, 2)
        self.assertFalse(any("✅" in c.args[2] for c in self.tg.call_args_list))
        self.site(facts())
        self.site(facts())
        self.assertEqual(self.tg.call_count, 3)
        self.assertIn("✅", self.tg.call_args.args[2])

    def test_record_counts_and_masking(self):
        url = A + "?phone=12345678900"
        result = self.site(facts(url, 204), facts(B, 200, text="Fatal error"))
        self.assertEqual(result["num_failed"], 2)
        self.assertEqual([r["result"] for r in self.records() if r["stage"] == "page"],
                         ["other", "content_error"])
        output = str(self.records()) + str(self.tg.call_args_list)
        self.assertNotIn("12345678900", output)

    def run_main(self, urls):
        with patch.object(monitor, "load_config", return_value=self.cfg.copy()), \
                patch.object(monitor, "read_url_list", return_value=urls):
            return monitor.main()

    def stats(self):
        return next(iter(json.loads(Path(self.cfg["stats_file"]).read_text("utf-8")).values()))

    def test_redirect_reports_and_daily(self):
        self.cfg["routes"] = {A: RouteRule(301, TARGET)}
        self.get.return_value = facts()
        self.assertFalse(self.run_main([A]))
        self.assertEqual(self.stats()["redirect_errors"], 1)
        self.assertEqual(self.stats()["failed_pages"], 1)
        self.tg.assert_called_once()
        self.get.return_value = ResponseFacts(A, TARGET, 200, 10, history=(Hop(301, A, TARGET),))
        self.assertTrue(self.run_main([A]))
        with patch.object(send_report, "STATS_FILE", self.cfg["stats_file"]), \
                patch.object(send_report, "TIMEZONE", "UTC"), patch.object(send_report, "_send_message") as send:
            send_report.send_report()
            self.assertIn("Ошибок редиректов: 1", send.call_args.args[0])
            self.assertIn("Успешных: 1", send.call_args.args[0])

    def test_incomplete(self):
        self.cfg["success_alerts_enabled"] = True
        self.get.side_effect = [facts(), RuntimeError()]
        for urls in ([], [A, B], ["bad-url"]):
            self.assertFalse(self.run_main(urls))
        self.tg.assert_not_called()
        self.assertEqual(self.stats()["incomplete_runs"], 3)

    def test_legacy_ci_variables_do_not_affect_monitoring(self):
        env = {"SPREADSHEET_ID": "unused", "GOOGLE_SERVICE_ACCOUNT_JSON": "missing.json",
               "SHEET_MODE": "unused", "URLS_FILE": "unused", "ALERTS_ENABLED": "false",
               "SUCCESS_ALERTS_ENABLED": "false", "STATS_FILE": self.cfg["stats_file"],
               "MONITOR_RESULTS_FILE": self.cfg["results_file"]}
        self.get.return_value = facts()
        with patch.dict(monitor.os.environ, env, clear=True), patch.object(monitor, "load_dotenv"), \
                patch.object(monitor, "read_url_list", return_value=[A]):
            self.assertTrue(monitor.main())
        self.assertFalse(self.records()[-1]["incomplete"])
        self.assertEqual(self.stats()["success"], 1)

    def test_local_report_error_still_makes_run_incomplete(self):
        self.cfg["results_file"] = str(self.root)
        self.get.return_value = facts()
        self.assertFalse(self.run_main([A]))
        self.assertEqual(self.stats()["incomplete_runs"], 1)

    def test_incomplete_policy(self):
        path = self.root / "policy.json"
        path.write_text(json.dumps({"routes": [{"url": A}]}), encoding="utf-8")
        self.cfg["policy_file"] = str(path)
        self.get.return_value = facts()
        self.assertFalse(self.run_main([A]))
        self.assertEqual(self.stats()["unconfirmed_routes"], 1)
        self.assertEqual(self.stats()["failed_pages"], 0)

    def test_real_xlsx_config_and_both_attempts(self):
        registry = self.root / "registry.xlsx"
        monitor.pd.DataFrame({"URL": [A, A, B]}).to_excel(registry, index=False)
        policy = self.root / "monitor.json"
        policy.write_text(json.dumps({
            "routes": [{"url": A, "code": 301, "final_url": TARGET, "parameters": "exact"}],
            "ssl_groups": {SITE: {"cert": {"hosts": ["a.example.org", "b.example.org"],
                                           "representative": "b.example.org"}}},
        }), encoding="utf-8")
        self.get.side_effect = [facts(), ResponseFacts(A, TARGET, 200, 10,
                                history=(Hop(301, A, TARGET),)), facts(B)]
        env = {"URLS_FILE": str(registry), "MONITOR_POLICY_FILE": str(policy),
               "MONITOR_RESULTS_FILE": self.cfg["results_file"], "PROXY_URLS": "one,two",
               "PROXIES_ENABLED": "true", "STATS_FILE": self.cfg["stats_file"],
               "ALERTS_ENABLED": "false", "SUCCESS_ALERTS_ENABLED": "false"}
        with patch.dict(monitor.os.environ, env, clear=True), patch.object(monitor, "load_dotenv"):
            self.assertTrue(monitor.main())
        self.ssl.assert_called_once_with("b.example.org", timeout=20)
        self.assertEqual(self.get.call_count, 3)
        self.assertEqual(self.stats()["total_pages"], 2)
        self.assertEqual(self.stats()["failed_pages"], 0)
        entry = self.records()[0]
        self.assertEqual(entry["selected"], 1)
        self.assertEqual(entry["attempts"][0]["result"], "redirect")
        self.assertEqual(entry["attempts"][1]["history"][0]["code"], 301)
        self.assertEqual(self.records()[-1]["stage"], "summary")

    def test_legacy_state_continue_incident(self):
        key = SITE + "||" + A + "||http_404"
        Path(self.cfg["alert_state_file"]).write_text(json.dumps({
            key: {"active": True, "consecutive_runs": 3, "last_notified_step": 1}}))
        self.site(facts(status=404))
        self.tg.assert_called_once()
        self.assertIn("Прогон ошибки: 4", self.tg.call_args.args[2])
        self.site(facts())
        self.assertEqual(self.tg.call_count, 2)
        self.assertEqual(monitor.load_alert_state(self.cfg["alert_state_file"]), {})

    def test_lost_redirect_rule_is_not_recovery(self):
        self.cfg["routes"] = {A: RouteRule(301, TARGET)}
        self.get.return_value = facts()
        self.assertFalse(self.run_main([A]))
        del self.cfg["routes"]
        self.assertFalse(self.run_main([A]))
        self.tg.assert_called_once()
        self.assertEqual(self.stats()["unconfirmed_routes"], 1)

    def test_invalid_policy_no_guessing(self):
        path = self.root / "policy.json"
        bad = {"ssl_groups": {SITE: {"x": {"hosts": ["a.example.org"]},
                                     "y": {"hosts": ["a.example.org"]}}}}
        path.write_text(json.dumps(bad), encoding="utf-8")
        self.cfg["policy_file"] = str(path)
        self.get.return_value = facts()
        self.assertFalse(self.run_main([A]))
        self.ssl.assert_not_called()
        self.assertEqual(self.stats()["ssl_unchecked"], 1)

    def test_confirmed_tls_error_excludes_success(self):
        self.cfg["success_alerts_enabled"] = True
        self.ssl.return_value = (False, "SSL_CERT_ERROR: expired")
        self.get.return_value = facts()
        self.assertFalse(self.run_main([A]))
        self.tg.assert_called_once()
        self.assertIn("SSL", self.tg.call_args.args[2])
        self.assertEqual(self.stats()["ssl_issues_sites"], 1)
        self.assertEqual(self.stats()["success"], 0)


class RequestsIntegrationTests(unittest.TestCase):
    def test_next_cookie_is_not_sent_to_wordpress_confirmation(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from threading import Thread

        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("Cookie")))
                self.send_response(404 if len(seen) == 1 else 200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Set-Cookie", "variant=next; Path=/")
                self.end_headers()
                self.wfile.write(b"<html>/_next/static/" if len(seen) == 1 else b"<html>/wp-content/")

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            path = "/city?region=1"
            url = f"http://127.0.0.1:{server.server_port}{path}"
            try:
                with patch.dict(monitor.os.environ, {"NO_PROXY": "127.0.0.1"}):
                    page = monitor.check_page(url, "127.0.0.1", {"timeout_seconds": 2})
            finally:
                server.shutdown()
                worker.join()
        self.assertEqual(seen, [(path, None), (path, None)])
        self.assertEqual(page.comparison, "next_404_wp_200")

    def test_real_requests_redirects_without_external_connections(self):
        # Leave requests' redirect machinery intact. Only replace the transport.
        def local_send(request, **options):
            self.assertTrue(options["verify"])
            if request.url == A:
                reply = response(A, 301, "/go")
            elif request.url == A + "go":
                reply = response(A + "go", 302, TARGET)
            else:
                self.assertEqual(request.url, TARGET)
                reply = response(TARGET, 200)
            reply.request = request
            return reply
        with patch.object(requests.adapters.HTTPAdapter, "send", side_effect=local_send) as send:
            result = monitor.request_with_timing(A, 2)
        self.assertEqual(send.call_count, 3)
        self.assertEqual(result.final_url, TARGET)
        self.assertTrue(evaluate(result, RouteRule(302, TARGET, 2)).ok)
        self.assertEqual(result.history[0].target, A + "go")
