import copy
from pathlib import Path
import tempfile
import unittest

from artifact_audit import audit_index, bibliography_differences
import build_software_table as builder


class SourceAuditTests(unittest.TestCase):
    def rows(self):
        return [dict(key=key,title=name,author='A and B',year='2026',
                     url_code='https://github.com/SRestLabUB/'+name,
                     url_dataset=f'https://doi.org/10.5281/zenodo.{i+1}',
                     note='(artifact evaluated; badges: '+badges+')')
                for i,(key,name,badges) in enumerate([
                    ('jiawei26ccsb','Janus','Available, Functional, Reproduced'),
                    ('jiawei26ccsa','TapSpy','Available, Functional, Reproduced'),
                    ('zhengsong26ccs','PatchAudit','Available, Functional')])]

    def audit(self,rows,artifacts):
        return audit_index(rows,artifacts,[],builder.BADGE_CATEGORIES,builder.paper_info)

    def test_all_three_papers_have_source_backed_badges(self):
        rows=self.rows()
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'input.bib'
            path.write_text('\n'.join('@article{'+r['key']+',\n'+
                '\n'.join(f' {k}={{{v}}},' for k,v in r.items() if k!='key')+'\n}' for r in rows))
            parsed=builder.parse_bib(path,include_unlinked=True)
        artifacts=builder.build_artifacts(parsed,[],[])
        report=self.audit(parsed,artifacts)
        self.assertEqual(report['badge_counts'],{'Available':3,'Functional':3,'Reusable':0,'Reproduced':2,'Replicated':0})
        for artifact,row in zip(artifacts,rows):
            self.assertEqual(artifact['badgeEvidence'][0]['note'],row['note'])
            self.assertGreaterEqual(len(artifact['badges']),2)

    def test_badge_loss_and_other_row_corruption_fail_validation(self):
        rows=self.rows()
        artifacts=builder.build_artifacts(rows,[],[])
        for defect in ('badge','paper','alternative','counter','source','row'):
            damaged=copy.deepcopy(artifacts)
            if defect=='badge': damaged[0]['badges']=[]
            elif defect=='paper': damaged[0]['papers']=[]
            elif defect=='alternative': damaged[0]['alternativeArtifacts']={}
            elif defect=='counter': damaged[0]['cached']['downloads']=999
            elif defect=='source': damaged[0]['sources'].append(damaged[0]['sources'][0])
            else: damaged.pop()
            with self.subTest(defect=defect),self.assertRaises(ValueError):
                self.audit(rows,damaged)

    def test_online_local_difference_is_reported_without_merging(self):
        local=self.rows()
        online=copy.deepcopy(local)
        for row in online:
            row['note']=''
        report=bibliography_differences(online,local,builder.BADGE_CATEGORIES)
        self.assertEqual(len(report['missing_badges']),3)
        self.assertEqual(len(report['missing_badges'][0]['missing_badges']),3)
        self.assertTrue(all(row['note']=='' for row in online))

    def test_badge_paper_without_url_code_is_explicitly_reported(self):
        rows=self.rows()+[{'key':'unlinked','title':'Unlinked','note':'badges: Available'}]
        artifacts=builder.build_artifacts(rows,[],[])
        report=self.audit(rows,artifacts)
        self.assertEqual(report['skipped_papers'],[
            {'key':'unlinked','reason':'No supported repository in url_code','badges':['Available']}])


if __name__=='__main__':
    unittest.main()
