import io
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from artifacts import ArtifactCrawler, canonical, table_inventory
from bib_reader import read_entries
from evidence import extract_claims, merge_claims, count_value
from pdf_scan import match_entries
from scan_discoveries import apply_reviews


class EvidenceTests(unittest.TestCase):
    def claims(self,text):return extract_claims(text,{'kind':'pdf','page':2},['paper'])

    def test_separate_discovery_confirmation_and_fixing(self):
        claims=self.claims('We found 12 zero-day vulnerabilities, including 7 confirmed vulnerabilities and 3 fixed vulnerabilities.')
        metrics={m['metric']:m['value'] for c in claims for m in c['metrics']}
        self.assertEqual(metrics['zero_days_found'],12)
        self.assertEqual(metrics['vulnerabilities_confirmed'],7)
        self.assertEqual(metrics['vulnerabilities_fixed'],3)
        self.assertTrue(all(c['review_status']=='needs_review' for c in claims))

    def test_comma_numbers_do_not_turn_48244_into_244(self):
        values=[m['value'] for c in self.claims('We analyzed 48,244 CVEs and found privacy issues.') for m in c['metrics']]
        self.assertEqual(values,[48244])

    def test_confirmed_by_developers_does_not_count_developers(self):
        claims=self.claims('We found 13 faulty patches; 7 have been confirmed by developers as exploitable zero-days.')
        self.assertFalse(any(m['metric']=='developers_involved' for c in claims for m in c['metrics']))

    def test_cve_mentions_are_not_assigned_discoveries(self):
        claims=self.claims('Prior work reports CVE-2020-12345 and CVE-2021-3456.')
        self.assertEqual(claims[0]['cve_mentions'],['CVE-2020-12345','CVE-2021-3456'])
        self.assertEqual(claims[0]['metrics'],[])
        self.assertTrue(any('prior work' in f for f in claims[0]['flags']))

    def test_number_words(self):
        self.assertEqual(count_value('one hundred and twenty-three'),123)
        values=[m['value'] for c in self.claims('We found twenty-three zero-day bugs.') for m in c['metrics']]
        self.assertEqual(values,[23])

    def test_confirmation_followup_keeps_its_topic(self):
        claims=self.claims('We discovered security vulnerabilities. We disclosed them to 12 developers who confirmed our reports.')
        self.assertTrue(any('vulnerabilities.' in c['quote'] and '12 developers' in c['quote'] for c in claims))

    def test_generic_bugs_are_not_automatically_vulnerabilities(self):
        claims=self.claims('Our vulnerability analysis found 21 bugs.')
        self.assertTrue(any(m['metric']=='bugs_found' for c in claims for m in c['metrics']))

    def test_repeated_versions_preserve_locations_without_adding_counts(self):
        claims=self.claims('We found 12 zero-day vulnerabilities.')
        other={**claims[0],'locator':{'page':3}}
        result=merge_claims(claims+[other])
        self.assertEqual(len(result),1)
        self.assertEqual(result[0]['other_locations'],[{'page':3}])

    def test_manual_review_cannot_invent_a_number(self):
        claims=self.claims('We found 12 zero-day vulnerabilities.')
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'reviews.json'
            path.write_text(json.dumps({claims[0]['id']:{'decision':'accept','reviewer':'test',
                'metrics':[{'metric':'zero_days_found','value':99,'number_text':'99','scope':'test'}]}}))
            with self.assertRaises(ValueError):apply_reviews(claims,path)


class ArtifactTests(unittest.TestCase):
    def crawler(self,path):
        return ArtifactCrawler(SimpleNamespace(output=path,max_download_mb=1,max_total_download_mb=2,
            artifact_cache_hours=24,max_artifact_documents=20,max_depth=2))

    def test_doi_alias_and_local_url_policy(self):
        self.assertEqual(canonical('https://doi.org/10.5281/zenodo.123'),'https://zenodo.org/records/123')
        self.assertEqual(canonical('https://zenodo.org/api/records/123'),'https://zenodo.org/api/records/123')
        self.assertEqual(canonical('https://zenodo.org/records/123/files/report.pdf'),'https://zenodo.org/records/123/files/report.pdf')
        self.assertEqual(canonical('https://github.com/a/b/tree/main/Vulnerability'),'https://github.com/a/b/tree/main/Vulnerability')
        for url in ['file:///etc/passwd','http://127.0.0.1/test','https://github.com','https://github.com/user',
                    'https://github.com/a/b,https://github.com/c/d']:
            with self.subTest(url=url),self.assertRaises(ValueError):canonical(url)

    def test_table_counts_are_explicitly_records_not_discoveries(self):
        raw=b'CVE,status\nCVE-2020-12345,confirmed\nCVE-2020-12345,fixed\n'
        result=table_inventory(raw,'findings.csv',{'url':'https://example.test/findings.csv'})
        self.assertEqual(result['row_count'],2)
        self.assertEqual(len(result['distinct_cve_column_values']),1)
        self.assertEqual(result['raw_status_counts'],{'confirmed':1,'fixed':1})
        entities=table_inventory(b'project,status\nA,found\nA,fixed\nB,found\n','findings.csv',{})
        self.assertEqual(entities['distinct_entity_column_value_counts'],{'project':2})

    def test_cached_only_does_not_use_network(self):
        with tempfile.TemporaryDirectory() as directory:
            crawler=self.crawler(Path(directory));crawler.args.cached_only=True
            with patch('artifacts.urlopen',side_effect=AssertionError('Network must not be used')):
                with self.assertRaises(ValueError):crawler.fetch('https://example.test/missing')
                (crawler.root/'body.bin').write_bytes(b'evidence')
                crawler.index['https://example.test/data']={'time':0,'file':'body.bin','final_url':'https://example.test/data'}
                self.assertEqual(crawler.fetch('https://example.test/data')[0],b'evidence')

    def test_dataset_repository_list_is_not_crawled_as_authored_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            crawler=self.crawler(Path(directory))
            item={'url':'https://github.com/lab/tool','paper_ids':['paper'],'depth':0}
            raw=b'url\nhttps://github.com/thirdparty/security-project\n'
            crawler.document(raw,'dataset.csv',item,'https://example.test/dataset.csv',{'url':'https://example.test/dataset.csv'})
            self.assertEqual(len(crawler.queue),0)
            self.assertEqual(crawler.tables[0]['row_count'],1)

    def test_disclosure_pages_are_terminal_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            crawler=self.crawler(Path(directory))
            item={'url':'https://github.com/lab/tool/issues/12','paper_ids':['paper'],'depth':1}
            crawler.follow_links('See https://github.com/lab/tool/issues/99',item,item['url'])
            self.assertEqual(len(crawler.queue),0)

    def test_github_directory_fallback_selects_reports_not_programs(self):
        with tempfile.TemporaryDirectory() as directory:
            crawler=self.crawler(Path(directory))
            item={'url':'https://api.github.com/repos/lab/tool/contents','paper_ids':['paper'],'depth':0}
            listing=[{'type':'dir','path':'Vulnerability','url':item['url']+'/Vulnerability'},
                     {'type':'file','path':'README.md','download_url':'https://raw.githubusercontent.com/lab/tool/HEAD/README.md'},
                     {'type':'file','path':'exploit.py','download_url':'https://example.test/exploit.py'},
                     {'type':'dir','path':'vendor','url':item['url']+'/vendor'}]
            with patch.object(crawler,'fetch',return_value=(json.dumps(listing).encode(),item['url'],'application/json','cached')):
                crawler.github_directory(item,item['url'])
            self.assertEqual(len(crawler.queue),2)

    def test_github_tree_file_redirect_uses_document_download(self):
        with tempfile.TemporaryDirectory() as directory:
            crawler=self.crawler(Path(directory))
            item={'url':'https://github.com/lab/tool/tree/main/Vulnerability/findings.pdf','paper_ids':['paper'],'depth':1}
            value={'type':'file','path':'Vulnerability/findings.pdf',
                   'download_url':'https://raw.githubusercontent.com/lab/tool/main/Vulnerability/findings.pdf'}
            with patch.object(crawler,'fetch',return_value=(json.dumps(value).encode(),item['url'],'application/json','cached')):
                crawler.github_directory(item,item['url'])
            self.assertEqual(len(crawler.queue),1)

    def test_archive_reading_does_not_extract_paths_or_execute_files(self):
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,'w') as archive:
            archive.writestr('repo/README.md','We found 3 zero-day vulnerabilities.')
            archive.writestr('../../escape.txt','not extracted')
            archive.writestr('repo/test_dir/fixture.txt','We found 999 vulnerabilities.')
            archive.writestr('repo/exploit.py','raise RuntimeError("do not execute")')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);crawler=self.crawler(root)
            item={'url':'https://github.com/lab/tool','paper_ids':['paper'],'depth':0}
            crawler.archive(stream.getvalue(),item,'https://example.test/archive.zip')
            self.assertEqual(len(crawler.documents),1)
            self.assertFalse((root/'escape.txt').exists())
            self.assertIn('3 zero-day',crawler.documents[0]['text'])
            self.assertTrue(any(r['status']=='unsafe_archive_member_skipped' for r in crawler.coverage))

    def test_shared_artifact_propagates_paper_associations(self):
        with tempfile.TemporaryDirectory() as directory:
            crawler=self.crawler(Path(directory))
            item={'url':'https://github.com/lab/tool','paper_ids':['one'],'depth':0}
            crawler.enqueue(item)
            crawler.enqueue({**item,'paper_ids':['two']})
            self.assertEqual(len(crawler.queue),1)
            self.assertEqual(crawler.pending[item['url']]['paper_ids'],['one','two'])


class BibTests(unittest.TestCase):
    def test_nested_fields_and_filename_variants(self):
        entries=read_entries('''% ignored
@article{paper, title={{A}: Tool}, url_pdf={https://example.test/tool.pdf}, url_code="https://github.com/a/b"}
''')
        self.assertEqual(entries[0]['title'],'{A}: Tool')
        matched,method=match_entries(Path('tool-local.pdf'),entries)
        self.assertEqual(matched[0]['key'],'paper')
        self.assertEqual(method,'filename_variant')


if __name__=='__main__':unittest.main()
