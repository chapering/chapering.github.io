import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

import artifact_sources as source
import build_software_table as builder
import collect_artifact_stats as collector


class ArtifactPipelineTests(unittest.TestCase):
    def row(self, key, code='', **fields):
        return {'key':key, 'url_code':code, 'title':key, 'author':'A and B', 'year':'2026',
                'note':'artifact evaluated; badges: Available, Functional', **fields}

    def test_doi_links_use_hosting_platform_labels_and_keep_urls(self):
        cases = {
            'https://doi.org/10.5281/zenodo.20480617': 'Zenodo',
            'https://dx.doi.org/10.5281/zenodo.20675481': 'Zenodo',
            'https://doi.org/10.6084/m9.figshare.22758932.v1': 'Figshare',
            'https://dx.doi.org/10.6084/m9.figshare.22758932.v2': 'Figshare',
            'https://zenodo.org/records/123': 'Zenodo',
            'https://figshare.com/articles/dataset/title/456/1': 'Figshare',
            'https://doi.org/10.1145/1234567': 'DOI',
        }
        for url,label in cases.items():
            with self.subTest(url=url):
                self.assertEqual(builder.parse_platform(url),label)
        zenodo = 'https://doi.org/10.5281/zenodo.20480617'
        figshare = 'https://doi.org/10.6084/m9.figshare.22758932.v1'
        arts = builder.build_artifacts([
            self.row('a','https://github.com/lab/Tool',url_dataset=zenodo,url_figshare=figshare)
        ],[{'artifact':zenodo,'downloads':20},{'artifact':figshare,'downloads':7}],[])
        self.assertEqual(arts[0]['alternativeArtifacts'],{zenodo:'Zenodo',figshare:'Figshare'})
        self.assertEqual(arts[0]['cached']['downloads'],27)
        html = builder.render_table(arts)
        self.assertIn(f'href="{zenodo}">Zenodo</a>',html)
        self.assertIn(f'href="{figshare}">Figshare</a>',html)

    def test_grouping_and_host_routing_and_deduplication(self):
        primary = 'https://github.com/newlab/Tool'
        rows = [self.row('one',primary, url_backup='https://github.com/student/Tool.git',
                         url_dataset='https://zenodo.org/records/123',
                         **{'url-alternative':'https://doi.org/10.5281/zenodo.123'}),
                self.row('two',primary.lower(), url_backup2='https://bitbucket.org/team/tool/src/master',
                         url_figshare='https://doi.org/10.6084/m9.figshare.456.v1'),
                self.row('ignored','',url_project=primary)]
        stats = [dict(artifact=primary, stars=10, forks=3, downloads=4),
                 dict(artifact='https://github.com/student/Tool',stars=5,forks=2,downloads=6),
                 dict(artifact='https://zenodo.org/records/123',views=100,downloads=20),
                 dict(artifact='https://doi.org/10.5281/zenodo.123',views=100,downloads=20),
                 dict(artifact='https://bitbucket.org/team/tool',forks=1,open_prs=2),
                 dict(artifact='https://figshare.com/articles/dataset/a/456/1',views=50,downloads=7)]
        result = builder.build_artifacts(rows,stats,[])
        self.assertEqual(len(result),1)
        art = result[0]
        self.assertEqual(art['name'],'Tool')
        self.assertEqual(len(art['papers']),2)
        self.assertEqual(len(art['alternativeArtifacts']),4)
        self.assertEqual(art['cached']['stars'],15)
        self.assertEqual(art['cached']['forks'],6)
        self.assertEqual(art['cached']['downloads'],37)
        self.assertEqual(art['cached']['views'],150)
        self.assertEqual(art['badges'],['Available','Functional'])

    def test_invalid_and_unknown_repos(self):
        rows = [self.row('missing','https://github.com/lab/missing'),
                self.row('unknown','https://github.com/lab/unknown')]
        arts = builder.build_artifacts(rows,[{'artifact':rows[0]['url_code'],'invalid':True}],[])
        self.assertEqual([a['name'] for a in arts],['unknown'])
        self.assertEqual(arts[0]['cached']['downloads'],'N/A')
        self.assertEqual(arts[0]['cached']['stars'],'N/A')

    def test_platform_numbering_and_badge_category_totals(self):
        self.assertEqual(builder.parse_platform('https://sourceforge.net/projects/tool'),'Sourceforge')
        self.assertEqual(builder.parse_platform('https://tool.sourceforge.net'),'Sourceforge')
        rows=[self.row('one','https://github.com/lab/tool',
                    url_backup='https://bitbucket.org/team/one',
                    url_backup2='https://bitbucket.org/team/two',
                    url_project='https://sourceforge.net/projects/tool'),
              self.row('two','https://github.com/lab/tool',note='Available, Functional'),
              self.row('three','https://github.com/lab/another',note='Available, Reproduced',
                    url_backup='https://bitbucket.org/team/three')]
        arts=builder.build_artifacts(rows,[],[])
        rendered=builder.render_table(arts)
        self.assertIn('href="https://bitbucket.org/team/one">BitBucket1</a>',rendered)
        self.assertIn('href="https://bitbucket.org/team/two">BitBucket2</a>',rendered)
        self.assertIn('href="https://bitbucket.org/team/three">BitBucket</a>',rendered)
        self.assertIn('href="https://sourceforge.net/projects/tool">Sourceforge</a>',rendered)
        footer=rendered.split('<tfoot>')[1].split('</tfoot>')[0]
        for badge,count in {'Available':2,'Functional':1,'Reusable':0,'Reproduced':1,'Replicated':0}.items():
            self.assertIn(f'{badge}: {count}',footer)

    def test_name_collisions_across_owners_do_not_merge(self):
        arts = builder.build_artifacts([self.row('a','https://github.com/a/tool'),
                                       self.row('b','https://github.com/b/tool')],[],[])
        self.assertEqual(len({a['id'] for a in arts}),2)

    def test_parsing_all_fields_and_online_default(self):
        bib = '''@article{a,
 title={A},
 url_code={https://github.com/lab/tool},
 url_backup2={https://bitbucket.org/lab/tool},
 url-alternative={https://zenodo.org/records/5},
 url_alternative={https://figshare.com/articles/dataset/title/6},
 url_zenodo={https://zenodo.org/records/7},
 note={(Available, Functional)}
}'''
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/'input.bib'
            p.write_text(bib)
            for parser in (builder.parse_bib, collector.parse_bib):
                row = parser(p)[0]
                self.assertEqual(len(list(source.linked_urls(row))),5)
                self.assertIn('Available',row['note'])
        with patch('artifact_sources.urlopen') as request:
            request.return_value.__enter__.return_value.read.return_value = bib.encode()
            self.assertEqual(source.read_bib(),bib)
            self.assertEqual(request.call_args.args[0].full_url,source.DEFAULT_BIB)

    def test_rate_limit_stops_repeated_requests_and_retains_cache(self):
        with patch.object(collector,'HTTP_CACHE',{}), patch.object(collector,'BLOCKED_HOSTS',set()), \
             patch.object(collector,'CACHE_PATH',None), patch.object(collector,'GITHUB_CALLS',0), \
             patch('collect_artifact_stats.urllib.request.urlopen') as request:
            request.side_effect = urllib.error.HTTPError('https://api.github.com/a',429,'throttled',{},None)
            with self.assertRaises(urllib.error.HTTPError):
                collector.request_json('https://api.github.com/a')
            with self.assertRaises(RuntimeError):
                collector.request_json('https://api.github.com/b')
            self.assertEqual(request.call_count,1)
            collector.HTTP_CACHE['https://api.github.com/b']={'time':0,'data':{'stars':9}}
            self.assertEqual(collector.request_json('https://api.github.com/b'),{'stars':9})

    def test_default_sort_and_page_preservation(self):
        arts = builder.build_artifacts([self.row('a','https://github.com/lab/a'),
                                        self.row('b','https://github.com/lab/b')],
                                       [{'artifact':'https://github.com/lab/a','stars':10,'downloads':0},
                                        {'artifact':'https://github.com/lab/b','stars':1,'downloads':20}],[])
        html = builder.render_table(arts)
        self.assertLess(html.index('>b</a>'),html.index('>a</a>'))
        self.assertEqual(builder.default_sort(arts),'downloads')
        for art in arts:
            art['cached']['downloads']='N/A'
        self.assertEqual(builder.default_sort(arts),'stars')
        original='Original lab content\n'+builder.START+'old'+builder.END+'\nFooter'
        updated=builder.append_or_replace(original,html)
        self.assertTrue(updated.startswith('Original lab content\n'))
        self.assertTrue(updated.endswith('\nFooter'))
        self.assertEqual(updated.count(builder.START),1)


if __name__ == '__main__':
    unittest.main()
