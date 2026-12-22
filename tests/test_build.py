"""Regression tests for the build: one class per fixed bug (T1-T16 of the bug list).

Run from the repository root: python3 -m unittest discover -s tests
"""
import contextlib
import copy
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_template_contract import template

import build


def hrefs(page):
    return re.findall(r'href="([^"]*)"', page)


def run_main(dist):
    """Run the whole build into dist, without its console output."""
    with mock.patch.object(build, 'DIST', dist), \
            contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        build.main()


class EditLink(unittest.TestCase):   # T1
    def test_benchmark_folder_has_the_xbow_level(self):
        t = template(); t['id'] = 'vt-xbow-001'; t['category'] = 'benchmarks'
        self.assertEqual(build.edit_url(t),
                         'https://github.com/HappyHackingSpace/vt-templates/blob/main/benchmarks/xbow/vt-xbow-001/index.yaml')

    def test_other_folders_keep_two_levels(self):
        t = template(); t['category'] = 'cves'
        self.assertTrue(build.edit_url(t).endswith('/blob/main/cves/vt-2025-1/index.yaml'))

    def test_no_category_no_link(self):
        t = template(); del t['category']
        self.assertEqual(build.edit_url(t), '')
        self.assertNotIn('Edit this lab', build.render_detail(t))


class ReferenceLinks(unittest.TestCase):   # T2
    def test_only_http_and_https_become_links(self):
        bad = ['javascript:alert(1)', ' JaVaScRiPt:x', 'data:x', '//evil.test', 'ftp://f.test/x']
        t = template(); t['info']['references'] = bad + ['HTTPS://OK.test/a', ' http://ok.test/b ']
        page = build.render_detail(t)
        links = hrefs(page)
        for r in bad:
            with self.subTest(r):
                self.assertFalse([h for h in links if r.strip().lower() in h.lower()])
                self.assertIn(f'<li>{build.e(r)}</li>', page)
        self.assertIn('HTTPS://OK.test/a', links)
        self.assertIn('http://ok.test/b', links)


class RailVersions(unittest.TestCase):
    def test_several_ranges_take_a_line_each(self):
        t = template(); t['info']['affected_versions'] = ['>= 1.0, < 1.4', '>= 2.0, < 2.2']
        self.assertIn('<dt>Affected</dt><dd class=""><div>&gt;= 1.0, &lt; 1.4</div><div>&gt;= 2.0, &lt; 2.2</div></dd>',
                      build.render_detail(t))

    def test_one_range_stays_beside_its_label(self):
        self.assertIn('<div class="srow"><dt>Affected</dt><dd class="">f-affected</dd></div>', build.render_detail(template()))


class OwnPageReference(unittest.TestCase):
    def test_the_page_does_not_list_itself(self):
        t = template(); t['info']['references'] = ['https://vulnerabletarget.com/VT-2025-1', 'https://f.test/x']
        refs = build.render_detail(t).split('id="references"')[1].split('</section>')[0]
        self.assertEqual(hrefs(refs), ['https://f.test/x'])
        t['info']['references'] = ['https://vulnerabletarget.com/vt-2025-1/']
        self.assertNotIn('id="references"', build.render_detail(t))


class SpokenLinkNames(unittest.TestCase):
    def test_id_and_name_are_separate_words(self):
        other = template(); other['id'] = 'vt-2025-2'
        page = build.render_detail(template(), related=[other], older=other)
        names = [re.sub(r'<[^>]+>', '', a) for a in re.findall(r'<a [^>]*href="\.\./VT-2025-2/">(.*?)</a>', page)]
        self.assertEqual(names, ['VT-2025-2 f-name', 'Older lab VT-2025-2 f-name'])


def fuzz_template():
    """The contract template plus the optional fields it leaves out."""
    t = template()
    t['info'].update({'ghsa': 'GHSA-f', 'ghsl': 'GHSL-f', 'cwe': 'CWE-1', 'simulated': True,
                      'patched_versions': ['f-patched'], 'cvss_v4': {'score': 9.0, 'severity': 'critical', 'metrics': 'f-m4'}})
    t.update({'owasp': ['A01'], 'remedy': 'f-remedy', 'references': ['https://f.test'], 'metadata': {'k': 'v'},
              'disclosure_timeline': [{'date': '2026-01-01', 'event': 'f-event'}]})
    t['providers']['docker-compose'].update({'image': 'f-image', 'ports': [80]})
    t['vulnerabilities'][0].update({'headers': {'X-F': 'v'}, 'authentication': {'required': True, 'type': 'basic'},
                                    'payload_details': 'f-details', 'vulnerable': True})
    return t


def paths(node, prefix=()):
    """Every key path and list index in a template."""
    items = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
    for k, v in items:
        yield prefix + (k,)
        yield from paths(v, prefix + (k,))


def render_everything(ts):
    order = build.newest_first(ts)
    rel = build.related_index(ts)
    for t in order:
        build.render_detail(t, rel[t['id']], order[0], order[-1])
    build.render_home(ts)
    json.dumps(build.lab_catalog(order))
    build.llms_txt(order); build.llms_full_txt(order); build.rss_feed(order)


WRONG = (5, 2.5, True, None, 'x', '', [], {}, ['a', 1, None, {'k': 1}, ['n']], {'k': 'v'}, [[1]], {'k': [1]})


class WrongTypes(unittest.TestCase):   # T3
    def load(self, data):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'templates.json')
            with open(p, 'w') as f:
                json.dump(data, f)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                return build.load_templates(p), err.getvalue()

    def test_a_wrong_type_in_any_field_does_not_stop_the_build(self):
        good = fuzz_template()
        other = template(); other['id'] = 'vt-2025-2'
        for path in paths(good):
            for wrong in WRONG:
                t = copy.deepcopy(good)
                node = t
                for k in path[:-1]:
                    node = node[k]
                node[path[-1]] = wrong
                with self.subTest(path=path, wrong=wrong):
                    ts, _ = self.load([t, copy.deepcopy(other)])
                    render_everything(ts)
                    self.assertIn('vt-2025-2', [x['id'] for x in ts])

    def test_valid_template_is_unchanged_and_silent(self):
        ts, err = self.load([fuzz_template()])
        self.assertEqual(ts, [fuzz_template()])
        self.assertEqual(err, '')

    def test_a_fix_is_reported(self):
        t = template(); t['vulnerabilities'][0]['note'] = 5
        ts, err = self.load([t])
        self.assertEqual(ts[0]['vulnerabilities'][0]['note'], '5')
        self.assertIn('vt-2025-1', err)
        self.assertIn('note', err)

    def test_owasp_object_of_older_templates_keeps_its_values(self):
        t = template(); t['owasp'] = {'category': 'A03:2021', 'name': 'Injection'}
        ts, _ = self.load([t])
        self.assertIn('A03:2021, Injection', build.render_detail(ts[0]))

    def test_bad_id_or_record_is_skipped(self):
        good = template()
        for bad_id in ('../x', 'a/b', '', '.hidden', 5, None, ['vt-1']):
            t = template(); t['id'] = bad_id
            with self.subTest(bad_id):
                ts, err = self.load([t, 'not a template', good])
                self.assertEqual([x['id'] for x in ts], ['vt-2025-1'])
                self.assertIn('skipped', err)

    def test_duplicate_id_is_skipped(self):
        ts, err = self.load([template(), template()])
        self.assertEqual(len(ts), 1)
        self.assertIn('skipped', err)

    def test_file_that_is_not_a_list_stops_the_build(self):
        with self.assertRaises(SystemExit):
            self.load({'id': 'vt-1'})


class RequireOg(unittest.TestCase):   # T4
    def test_exit_1_when_required_and_missing(self):
        with tempfile.TemporaryDirectory() as d:
            marker = os.path.join(d, 'keep')
            open(marker, 'w').close()
            with mock.patch.object(build, 'og', None), mock.patch.dict(os.environ, {'REQUIRE_OG': '1'}):
                with self.assertRaises(SystemExit) as cm:
                    run_main(d)
            self.assertEqual(cm.exception.code, 1)
            self.assertTrue(os.path.exists(marker), 'dist must stay when the build refuses to start')

    def test_fallback_when_not_required(self):
        env = {k: v for k, v in os.environ.items() if k != 'REQUIRE_OG'}
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(build, 'og', None), mock.patch.dict(os.environ, env, clear=True):
                run_main(os.path.join(d, 'dist'))
            self.assertTrue(os.path.exists(os.path.join(d, 'dist', 'index.html')))


class OgImageAlt(unittest.TestCase):   # T5
    ALT = r'<meta property="og:image:alt" content="([^"]*)">'

    def test_lab_image_is_described_by_the_lab_heading(self):
        with mock.patch.object(build, 'og', object()):
            page = build.render_detail(template())
        self.assertEqual(re.search(self.ALT, page).group(1), 'VT-2025-1 (CVE-2025-1): f-name')

    def test_shared_image_keeps_the_site_sentence(self):
        with mock.patch.object(build, 'og', None):
            pages = [build.render_detail(template()), build.render_home([template()]), build.render_404()]
        for page in pages:
            self.assertEqual(re.search(self.ALT, page).group(1), build.e(build.HOME_OG_ALT))


class InlineUrls(unittest.TestCase):   # T6
    def code(self, s):
        return '<code class="ic">' + s + '</code>'

    def test_trailing_punctuation_stays_outside_the_code(self):
        for src, want in (('see http://a/b.', 'see ' + self.code('http://a/b') + '.'),
                          ('(http://a/b)', '(' + self.code('http://a/b') + ')'),
                          ('at http://a/b), then', 'at ' + self.code('http://a/b') + '), then'),
                          ("'http://a/b'", '&#x27;' + self.code('http://a/b') + '&#x27;'),
                          ('"http://a/b"', '&quot;' + self.code('http://a/b') + '&quot;'),
                          ('http://a/b, http://c/d', self.code('http://a/b') + ', ' + self.code('http://c/d'))):
            with self.subTest(src):
                self.assertEqual(build.inline(src), want)

    def test_balanced_brackets_stay_in_the_url(self):
        for url in ('http://a/wiki/Foo_(bar)', 'http://127.0.0.1:<mapped-port>/x'):
            with self.subTest(url):
                self.assertEqual(build.inline(url), self.code(build.e(url)))

    def test_url_inside_backticks_is_not_wrapped_twice(self):
        self.assertEqual(build.inline('run `curl http://a/b` now'), 'run ' + self.code('curl http://a/b') + ' now')
        self.assertEqual(build.inline('`a` http://b/c `d`').count('<code'), 3)

    def test_unclosed_backtick_is_text(self):
        self.assertEqual(build.inline('a ` http://a/b'), 'a ` ' + self.code('http://a/b'))

    def test_text_is_escaped(self):
        self.assertEqual(build.inline('<b> & `<i>`'), '&lt;b&gt; &amp; ' + self.code('&lt;i&gt;'))


class SeverityFromScore(unittest.TestCase):   # T7
    def sev(self, score, severity=None):
        t = template(); t['info']['cvss'] = {'score': score}
        if severity is not None:
            t['info']['cvss']['severity'] = severity
        return t, build.sev_of(t)

    def test_bands(self):
        for score, want in ((0, ''), (0.1, 'low'), (3.9, 'low'), (4.0, 'medium'), (6.9, 'medium'), (7.0, 'high'),
                            (8.9, 'high'), (9.0, 'critical'), (10.0, 'critical'), (10.1, ''), ('10.0', 'critical'),
                            ('x', ''), (None, ''), (-1, ''), (float('nan'), ''), ([9.8], '')):
            with self.subTest(score=score):
                self.assertEqual(self.sev(score)[1], want)

    def test_declared_severity_wins(self):
        self.assertEqual(self.sev(9.8, 'Low')[1], 'low')

    def test_no_cvss_no_severity(self):
        t = template(); del t['info']['cvss']
        self.assertEqual(build.sev_of(t), '')

    def test_chip_and_filter_use_the_derived_severity(self):
        t, _ = self.sev(9.8)
        self.assertIn('<span class="sev sev-critical">CRITICAL 9.8</span>', build.render_detail(t))
        self.assertIn('data-sev="critical"', build.render_home([t]))
        self.assertEqual(build.lab_catalog([t])[0]['severity'], 'critical')


class PocFiles(unittest.TestCase):   # T8
    def test_file_names_link_to_the_lab_folder(self):
        t = template(); t['category'] = 'cves'
        t['poc'].update({'semgrep': ['rule.yaml'], 'bambda': ['f.bambda'], 'other': 'x.txt'})
        page = build.render_detail(t)
        self.assertNotIn('[&quot;', page)
        base = 'https://github.com/HappyHackingSpace/vt-templates/blob/main/cves/vt-2025-1/'
        self.assertIn(f'Semgrep rule: <a href="{base}rule.yaml">rule.yaml</a>', page)
        self.assertIn(f'Burp Bambda: <a href="{base}f.bambda">f.bambda</a>', page)
        self.assertIn(f'other: <a href="{base}x.txt">x.txt</a>', page)
        self.assertIn(f'Nuclei detection: <a href="{base}f-nuclei.yaml">f-nuclei.yaml</a>', page)

    def test_no_link_without_a_folder_or_for_a_path(self):
        t = template(); del t['category']; t['poc']['semgrep'] = ['rule.yaml']
        self.assertIn('Semgrep rule: rule.yaml</p>', build.render_detail(t))
        t = template(); t['poc']['semgrep'] = ['../../x', 'a b']
        page = build.render_detail(t)
        self.assertIn('Semgrep rule: ../../x, a b</p>', page)


class NotFoundPage(unittest.TestCase):   # T9, T10
    def test_no_canonical_and_no_og_url(self):
        page = build.render_404()
        self.assertNotIn('rel="canonical"', page)
        self.assertNotIn('og:url', page)
        self.assertNotIn('href=""', page)

    def test_other_pages_keep_them(self):
        for page in (build.render_detail(template()), build.render_home([template()])):
            self.assertIn('<link rel="canonical" href="https://vulnerabletarget.com/', page)
            self.assertIn('<meta property="og:url" content="https://vulnerabletarget.com/', page)

    def test_script_uses_the_tolerant_path_reader(self):
        self.assertIn('vtPathSegment(location.pathname)', build.NOTFOUND_JS)
        self.assertEqual(build.NOTFOUND_JS.count('decodeURIComponent'), build.PATH_SEGMENT_JS.count('decodeURIComponent'))

    @unittest.skipUnless(shutil.which('node'), 'needs node to run the page script')
    def test_malformed_percent_path_still_gives_the_segment(self):
        cases = {'/VT-2025-1%': 'VT-2025-1', '/VT-2025-1%zz/': 'VT-2025-1zz', '/a%20b/': 'a b', '/%E0%A4%A/x': 'x',
                 '/VT-2025-1/': 'VT-2025-1', '/': '', '/%C3%A9': 'é'}
        js = build.PATH_SEGMENT_JS + ';console.log(JSON.stringify(' + json.dumps(list(cases)) + '.map(vtPathSegment)))'
        out = subprocess.run(['node', '-e', js], capture_output=True, text=True, check=True).stdout
        self.assertEqual(json.loads(out), list(cases.values()))


class FeedAuthor(unittest.TestCase):   # T11
    def test_missing_author_is_the_organisation(self):
        t = template(); del t['info']['author']
        feed = build.rss_feed([t])
        self.assertIn('<dc:creator>HappyHackingSpace</dc:creator>', feed)
        self.assertNotIn('omarkurt', feed)

    def test_named_author_stays(self):
        self.assertIn('<dc:creator>f-author</dc:creator>', build.rss_feed([template()]))


class StableOrder(unittest.TestCase):   # T12
    def test_same_date_orders_by_id_whatever_the_input_order(self):
        ts = []
        for i, date in ((1, '2026-02-06'), (2, '2026-02-06'), (3, '2026-02-06'), (4, '2026-03-01'), (5, None)):
            t = template(); t['id'] = f'vt-2025-{i}'; t['added_date'] = date
            ts.append(t)
        want = ['vt-2025-4', 'vt-2025-3', 'vt-2025-2', 'vt-2025-1', 'vt-2025-5']
        for order in (ts, ts[::-1], ts[2:] + ts[:2]):
            self.assertEqual([t['id'] for t in build.newest_first(order)], want)


class PublishedFiles(unittest.TestCase):   # T13, and the whole build as a smoke test
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dist = os.path.join(cls.tmp.name, 'dist')
        with mock.patch.dict(os.environ, {'REQUIRE_OG': ''}):
            run_main(cls.dist)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_only_the_used_brand_file_is_published(self):
        self.assertEqual(os.listdir(os.path.join(self.dist, 'assets', 'brand')), ['hhs.svg'])

    def test_every_local_file_a_page_asks_for_exists(self):
        home = open(os.path.join(self.dist, 'index.html')).read()
        manifest = json.load(open(os.path.join(self.dist, 'site.webmanifest')))
        wanted = [h for h in hrefs(home) if h.startswith('/') and '.' in h]
        wanted += re.findall(r'<img src="(?:\./)?([^"]+)"', home) + [i['src'] for i in manifest['icons']] + ['/og-image.png']
        self.assertIn('assets/brand/hhs.svg', wanted)
        for path in wanted:
            with self.subTest(path):
                self.assertTrue(os.path.isfile(os.path.join(self.dist, path.split('?')[0].lstrip('/'))))


class HomeSearch(unittest.TestCase):   # T14
    def test_placeholder_fits_a_narrow_screen(self):
        self.assertIn('placeholder="Search labs"', build.render_home([template()]))


class SiteDescription(unittest.TestCase):   # T15
    def test_llms_txt_does_not_promise_requests_on_every_page(self):
        text = build.llms_txt([template()])
        self.assertNotIn('Each lab page documents the vulnerability (summary, root cause, impact), the exploitation steps', text)
        self.assertIn('Where the template documents them', text)

    def test_readme_says_the_same(self):
        readme = open(os.path.join(build.HERE, 'README.md')).read()
        self.assertNotIn('Every lab page documents the vulnerability (summary, root cause, impact), the exploitation steps', readme)


class AllTags(unittest.TestCase):   # T16
    def test_detail_page_shows_every_tag(self):
        t = template(); t['info']['tags'] = [f'f-tag-{i}' for i in range(6)]
        page = build.render_detail(t)
        for tag in t['info']['tags']:
            self.assertIn(f'<span class="tag">{tag}</span>', page)


if __name__ == '__main__':
    unittest.main()
