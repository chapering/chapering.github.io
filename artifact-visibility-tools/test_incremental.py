import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import collect_artifact_stats as collector
from incremental import json_text, write_if_changed


class IncrementalCollectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.bib=self.root/'input.bib'
        self.out=self.root/'stats.json'
        self.now=1000000.0
        self.patch=patch.multiple(collector,BIB=str(self.bib),OUT=str(self.out),REPO_CACHE=None,
            IDENTITY_BY='url_code',GITHUB_MODE='public-api',REFRESH_SECONDS=86400,
            CHANGED_ONLY=False,FORCE_REFRESH=False,REQUEST_FAILURES=0,HTTP_CACHE={},
            CACHE_PATH=None,BLOCKED_HOSTS=set(),GITHUB_METADATA={},GITHUB_CALLS=0)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.clock=patch('collect_artifact_stats.time.time',side_effect=lambda:self.now)
        self.clock.start()
        self.addCleanup(self.clock.stop)
        self.github=patch('collect_artifact_stats.github_stats',side_effect=lambda repo:{
            'artifact':f'https://github.com/{repo}','stars':7,'forks':2,'downloads':0})
        self.gh=self.github.start()
        self.addCleanup(self.github.stop)
        self.zenodo=patch('collect_artifact_stats.zenodo_stats',side_effect=lambda ident:{
            'artifact':f'https://zenodo.org/records/{ident}','views':10,'downloads':20})
        self.zen=self.zenodo.start()
        self.addCleanup(self.zenodo.stop)

    def bibliography(self,rows):
        blocks=[]
        for key,fields in rows:
            row={'title':key,'year':'2026','url_code':'https://github.com/lab/tool',**fields}
            blocks.append('@article{'+key+',\n'+''.join(f' {k}={{{v}}},\n' for k,v in row.items())+'}\n')
        self.bib.write_text('\n'.join(blocks),encoding='utf-8')

    def run_collect(self):
        with contextlib.redirect_stdout(io.StringIO()):
            rows,errors=collector.collect()
        write_if_changed(self.out,json_text({'rows':rows,'errors':errors,'source':str(self.bib),
            '_entries':collector.RUN_ENTRIES}))
        return rows,collector.RUN_SUMMARY.copy()

    def test_identical_run_reuses_all_sources_and_keeps_file_timestamp(self):
        self.bibliography([('one',{'url_dataset':'https://zenodo.org/records/123'})])
        self.run_collect()
        stamp=self.out.stat().st_mtime_ns
        self.gh.reset_mock();self.zen.reset_mock()
        rows,plan=self.run_collect()
        self.gh.assert_not_called();self.zen.assert_not_called()
        self.assertEqual(plan['sources_selected'],0)
        self.assertEqual(plan['sources_reused'],2)
        self.assertEqual(plan['papers_changed'],0)
        self.assertEqual(self.out.stat().st_mtime_ns,stamp)

    def test_metadata_and_alias_change_needs_no_network(self):
        self.bibliography([('one',{'url_dataset':'https://zenodo.org/records/123'})])
        self.run_collect()
        self.gh.reset_mock();self.zen.reset_mock()
        self.bibliography([('one',{'title':'Updated title','note':'Available, Reproduced',
            'url_dataset':'https://doi.org/10.5281/zenodo.123'})])
        rows,plan=self.run_collect()
        self.assertEqual(plan['papers_changed'],1)
        self.assertEqual(plan['sources_selected'],0)
        self.assertIn('Updated title',{r['paper'] for r in rows})
        self.gh.assert_not_called();self.zen.assert_not_called()

    def test_added_source_is_only_source_fetched_then_removal_is_pruned(self):
        self.bibliography([('one',{})])
        self.run_collect()
        self.gh.reset_mock()
        self.bibliography([('one',{}),('two',{'url_dataset':'https://zenodo.org/records/456'})])
        _,plan=self.run_collect()
        self.assertEqual(plan['papers_added'],1)
        self.assertEqual(plan['sources_selected'],1)
        self.zen.assert_called_once_with('456')
        self.gh.assert_not_called()
        self.bibliography([('one',{})])
        self.zen.reset_mock()
        rows,plan=self.run_collect()
        self.assertEqual(plan['papers_removed'],1)
        self.assertTrue(all('456' not in r['artifact'] for r in rows))
        self.zen.assert_not_called()

    def test_expiry_changed_only_and_force_refresh(self):
        self.bibliography([('one',{'url_dataset':'https://zenodo.org/records/123'})])
        self.run_collect()
        self.gh.reset_mock();self.zen.reset_mock()
        self.now+=86401
        with patch.object(collector,'CHANGED_ONLY',True):
            _,plan=self.run_collect()
        self.assertEqual(plan['sources_selected'],0)
        _,plan=self.run_collect()
        self.assertEqual(plan['reasons'],{'expired':2})
        self.gh.reset_mock();self.zen.reset_mock()
        with patch.object(collector,'FORCE_REFRESH',True):
            _,plan=self.run_collect()
        self.assertEqual(plan['reasons'],{'forced':2})
        self.gh.assert_called_once();self.zen.assert_called_once()

    def test_failed_refresh_keeps_counters_and_retries_after_cooldown(self):
        self.bibliography([('one',{'url_dataset':'https://zenodo.org/records/123'})])
        self.run_collect()
        self.now+=86401
        self.zen.side_effect=RuntimeError('temporarily unavailable')
        rows,_=self.run_collect()
        old=next(r for r in rows if 'zenodo' in r['artifact'])
        self.assertEqual(old['downloads'],20)
        self.assertLess(old['_source_meta']['last_success'],old['_source_meta']['last_attempt'])
        self.zen.reset_mock()
        self.run_collect()
        self.zen.assert_not_called()
        self.now+=3601
        self.zen.side_effect=lambda ident:{'artifact':f'https://zenodo.org/records/{ident}','downloads':21}
        rows,plan=self.run_collect()
        self.zen.assert_called_once_with('123')
        self.assertEqual(plan['reasons'],{'retry':1})
        self.assertEqual(next(r for r in rows if 'zenodo' in r['artifact'])['downloads'],21)


if __name__=='__main__':
    unittest.main()
