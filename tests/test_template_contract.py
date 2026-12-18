"""Checks that the site still shows every template field that it documents (docs/SCHEMA.md).

Run from the repository root with Python 3.12 or newer: python3 -m unittest discover tests
"""
import hashlib
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import build


def template():
    """A template in which each value names its field."""
    return {
        'id': 'vt-2025-1', 'category': 'f-category', 'added_date': '2026-01-02T00:00:00Z',
        'info': {
            'name': 'f-name', 'description': 'f-description', 'author': 'f-author', 'type': 'CVE',
            'targets': ['f-target'], 'tags': ['f-tag'], 'cve': 'CVE-2025-1', 'difficulty': 'Easy',
            'cvss': {'score': 9.8, 'severity': 'critical', 'metrics': 'f-metrics'},
            'affected_versions': ['f-affected'], 'fixed_version': 'f-fixed', 'references': ['https://f-reference.test'],
        },
        'technical': 'f-technical', 'impact': 'f-impact', 'remediation': ['f-remediation'],
        'post-install': ['f-post-install'], 'poc': {'nuclei': ['f-nuclei.yaml'], 'manual': ['1. f-step']},
        'providers': {'docker-compose': {'path': 'docker-compose.yaml'}},
        'vulnerabilities': [{
            'id': 'f-id', 'name': 'f-finding', 'cwe': 'CWE-89', 'description': 'f-detail', 'method': 'PATCH', 'endpoint': '/f-endpoint',
            'param': 'f-param', 'location': 'cookie', 'auth_required': True, 'precondition': 'f-precondition', 'chain': ['f-chain'],
            'request': 'GET /f-request HTTP/1.1', 'response': 'f-response', 'highlight': 'f-highlight',
            'payloads': [{'name': 'f-payload', 'value': 'f-value', 'note': 'f-hint'}],
            'indicators': {'success': ['f-success'], 'failure': ['f-failure']}, 'note': 'f-note',
        }],
    }


class TemplateContract(unittest.TestCase):
    def test_page_shows_every_field(self):
        page = build.render_detail(template())
        for text in ('f-category f-name f-description f-author f-target f-tag CVE-2025-1 CWE-89 Easy 9.8 CRITICAL '
                     'f-metrics f-affected f-fixed f-reference f-technical f-impact f-remediation f-post-install '
                     'f-nuclei.yaml f-step (cookie) f-finding f-detail PATCH /f-endpoint f-param f-precondition f-chain f-request '
                     'f-response f-highlight f-payload f-value f-hint f-success f-failure f-note').split():
            with self.subTest(text):
                self.assertIn(text, page)
        self.assertIn('auth required', page)

    def test_top_bar_has_only_the_theme_switch(self):
        page = build.render_detail(template())
        self.assertNotIn('read-panel', page)
        self.assertNotIn('High contrast', page)
        # the page script stops at the first element that it cannot find, so each id must exist in the page
        ids = re.findall(r"getElementById\('([^']+)'\)", build.UI_JS)
        self.assertIn('mode-btn', ids)
        for i in ids:
            with self.subTest(i):
                self.assertIn(f'id="{i}"', page)

    def test_one_finding_without_a_list(self):
        t = template()
        t['vulnerabilities'] = t['vulnerabilities'][0]
        self.assertIn('/f-endpoint', build.render_detail(t))

    def test_both_forms_of_authentication(self):
        for form in ({'auth_required': False}, {'authentication': {'required': False, 'type': 'none'}}):
            with self.subTest(form):
                t = template()
                del t['vulnerabilities'][0]['auth_required']
                t['vulnerabilities'][0].update(form)
                self.assertIn('unauthenticated', build.render_detail(t))

    def test_manual_steps_are_a_list(self):
        self.assertIn('<li>f-step</li>', build.render_detail(template()))

    def test_negative_control(self):
        t = template()
        self.assertNotIn('Negative control', build.render_detail(t))
        t['vulnerabilities'].append({'id': 'safe', 'name': 'f-safe', 'cwe': 'CWE-564', 'vulnerable': False})
        self.assertIn('Negative control', build.render_detail(t))
        self.assertEqual(build.lab_catalog([t])[0]['cwe'], 'CWE-89')

    def test_cwe_of_findings_and_of_older_templates(self):
        t = template()
        t['vulnerabilities'] += [{'cwe': 'CWE-79'}, {'cwe': 'CWE-89'}]
        self.assertEqual(build.cwes_of(t), ['CWE-89', 'CWE-79'])
        page = build.render_detail(t)
        for n in ('89', '79'):
            self.assertIn(f'cwe.mitre.org/data/definitions/{n}.html', page)
        self.assertEqual(build.cwes_of({'info': {'cwe': 'CWE-22'}, 'vulnerabilities': {'param': 'a'}}), ['CWE-22'])
        self.assertEqual(build.cwes_of({'info': {}}), [])

    def test_related_labs_share_a_cwe(self):
        ts = []
        for i in range(9):
            ts.append({**template(), 'id': f'vt-{i}', 'info': {'targets': [f't{i}']}, 'vulnerabilities': [{'cwe': f'CWE-{i}'}]})
        ts[8]['vulnerabilities'][0]['cwe'] = 'CWE-3'
        self.assertEqual([x['id'] for x in build.related_index(ts)['vt-3']], ['vt-8'])

    def test_catalog_record(self):
        record = build.lab_catalog([template()])[0]
        self.assertEqual(set(record), {'id', 'vt_id', 'url', 'name', 'type', 'cve', 'cwe', 'severity', 'cvss',
                                       'difficulty', 'targets', 'tags', 'added', 'summary', 'run'})

    def test_list_marks_are_removed(self):
        for mark in ('-', '*', '•', '1.', '2)'):
            with self.subTest(mark=mark):
                self.assertEqual(build.prose(f'{mark} one\n{mark} two'), '<ul class="plain"><li>one</li><li>two</li></ul>')
        self.assertEqual(build.prose('a - b\nc'), '<p>a - b c</p>', 'a mark inside a line stays')

    def test_stylesheet_link_changes_with_the_stylesheet(self):
        with open(os.path.join(build.HERE, 'assets', 'app.css'), 'rb') as f:
            version = hashlib.sha256(f.read()).hexdigest()[:10]
        self.assertIn(f'href="../assets/app.css?v={version}"', build.render_detail(template()))

    def test_contents_list_is_closed_and_inside_the_content(self):
        page = build.render_detail(template())
        main, rail = page.split('<aside>')
        self.assertIn('<details class="toc"><summary>On this page', main)
        self.assertIn('<li><a href="#summary">Summary</a></li>', main)
        self.assertNotIn('On this page', rail)

    def test_rail_does_not_repeat_the_header_chips(self):
        t = template()
        t['info']['cvss']['metrics'] = 'CVSS:3.1/AV:N'
        rail = build.render_detail(t).split('<aside>')[1].split('</aside>')[0]
        for label in ('Type', 'Difficulty'):
            self.assertNotIn(f'<dt>{label}</dt>', rail)
        # the vector carries a <wbr> after each "/" so it wraps only at metric boundaries
        self.assertIn('<dt>CVSS v3.1</dt><dd class="">CVSS:3.1/<wbr>AV:N</dd>', rail)
        self.assertNotIn('9.8', rail)

    def test_long_text_is_reflowed_but_indented_blocks_stay(self):
        t = template()
        t['technical'] = 'first line\nsecond `line`\n\n1. step\n   more'
        page = build.render_detail(t)
        self.assertIn('<p>first line second <code class="ic">line</code></p>', page)
        self.assertIn('<div class="mll">1. step\n   more</div>', page)

    def test_bare_urls_and_post_install_render_as_inline_code(self):
        t = template()
        t['impact'] = 'reachable at http://127.0.0.1:8089 on the lab host'
        t['post-install'] = ['Run: curl http://127.0.0.1:8089/']
        page = build.render_detail(t)
        self.assertIn('<code class="ic">http://127.0.0.1:8089</code>', page)      # bare URL in prose
        self.assertIn('<li>Run: curl <code class="ic">http://127.0.0.1:8089/</code></li>', page)  # setup-note URL

    def test_contribute_links_are_in_the_top_bar_only(self):
        page = build.render_detail(template())
        top, rest = page.split('</header>', 1)
        for label in ('Request or report a lab', 'Submit a template', 'GitHub'):
            self.assertIn(f'rel="noopener">{label}</a>', top.split('<details class="navmenu"')[1])
            self.assertNotIn(f'>{label}</a>', rest.split('<footer>')[1])
        self.assertNotIn('&copy;', page)

    def test_advisory_labs_share_the_cve_filter(self):
        cve, ghsa = template(), template()
        ghsa['id'] = 'vt-advisory'
        ghsa['info']['type'] = 'GHSA'
        page = build.render_home([cve, ghsa])
        self.assertIn('data-val="CVE">CVE &amp; advisory<span class="pc"><span class="sr"> (</span>2<', page)
        self.assertNotIn('data-val="GHSA"', page)
        self.assertEqual(page.count('data-type="CVE"'), 2)
        self.assertIn('<span class="type">GHSA</span>', page)


if __name__ == '__main__':
    unittest.main()
