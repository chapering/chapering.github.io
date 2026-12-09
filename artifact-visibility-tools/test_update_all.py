import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import contextlib
import io
from unittest.mock import patch

import update_all


class PythonEntryPointTests(unittest.TestCase):
    def prepare(self, root):
        (root / '_pages').mkdir()
        page = root / '_pages/software.html'
        page.write_text('<h1>Original lab software</h1>\n', encoding='utf-8')
        (root / 'input.bib').write_text('''@article{paper,
 title={A Tool},
 author={A and B},
 year={2026},
 url_code={https://github.com/lab/Tool},
 note={artifact evaluated; badges: Available, Functional}
}''', encoding='utf-8')
        (root / 'artifact_stats.json').write_text(json.dumps({'rows':[
            {'artifact':'https://github.com/lab/Tool', 'stars':7,'forks':2,'downloads':3}
        ]}), encoding='utf-8')
        return page

    def test_end_to_end_with_real_python_children_from_another_directory(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as cwd:
            root = Path(directory)
            page = self.prepare(root)
            bib_before = (root/'input.bib').read_bytes()
            result = subprocess.run([
                sys.executable, str(Path(update_all.__file__).resolve()),
                '--project-root', str(root), '--bib', 'input.bib',
                '--github-mode','skip','--sort-by','stars',
            ], cwd=cwd, capture_output=True, text=True)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            html = page.read_text(encoding='utf-8')
            self.assertTrue(html.startswith('<h1>Original lab software</h1>\n'))
            self.assertIn('const requestedSort = "stars";',html)
            data = json.loads((root/'software_artifacts.generated.json').read_text())
            self.assertEqual(len(data),1)
            self.assertEqual(data[0]['name'],'Tool')
            self.assertEqual(data[0]['cached']['stars'],7)
            self.assertEqual(data[0]['cached']['forks'],2)
            self.assertEqual(data[0]['badges'],['Available','Functional'])
            self.assertEqual((root/'input.bib').read_bytes(),bib_before)
            self.assertEqual((root/'artifact_source.bib').read_bytes(),bib_before)
            self.assertTrue((root/'artifact_stats.json').exists())
            self.assertTrue((root/'artifact_update_state.json').exists())
            stamps={p:p.stat().st_mtime_ns for p in (page,root/'artifact_stats.json',
                    root/'artifact_source.bib',root/'software_artifacts.generated.json',root/'artifact_update_state.json')}
            second=subprocess.run([
                sys.executable,str(Path(update_all.__file__).resolve()),
                '--project-root',str(root),'--bib','input.bib',
                '--github-mode','skip','--sort-by','stars',
            ],cwd=cwd,capture_output=True,text=True)
            self.assertEqual(second.returncode,0,second.stdout+second.stderr)
            self.assertIn('0 sources to check',second.stdout)
            self.assertIn('No table changes',second.stdout)
            self.assertEqual(stamps,{p:p.stat().st_mtime_ns for p in stamps})
            (root/'input.bib').write_text((root/'input.bib').read_text().replace('Available, Functional','Available, Functional, Reproduced'))
            changed=subprocess.run([
                sys.executable,str(Path(update_all.__file__).resolve()),
                '--project-root',str(root),'--bib','input.bib',
                '--github-mode','skip','--sort-by','stars',
            ],cwd=cwd,capture_output=True,text=True)
            self.assertEqual(changed.returncode,0,changed.stdout+changed.stderr)
            self.assertIn('0 sources to check',changed.stdout)
            self.assertIn('Reproduced: 1',page.read_text())

    def test_default_online_source_and_interpreter_forwarding(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            self.prepare(root)
            args=update_all.argument_parser().parse_args(['--project-root',str(root)])
            def fake_child(command,**kwargs):
                if 'collect_artifact_stats.py' in command[1]:
                    (root/'artifact_source.bib').write_text((root/'input.bib').read_text())
                else:
                    (root/'software_artifacts.generated.json').write_text('[]')
                    (root/'artifact_audit.json').write_text('{"status":"passed"}')
            with patch('update_all.subprocess.run',side_effect=fake_child) as child, patch('update_all.fetch_repositories') as legacy:
                update_all.run(args)
            self.assertEqual(child.call_count,2)
            first,second=[call.args[0] for call in child.call_args_list]
            self.assertEqual(first[0],sys.executable)
            self.assertEqual(first[2],'https://chapering.github.io/pubs/hcaipub.bib')
            self.assertEqual(second[second.index('--bib')+1],str(root/'artifact_source.bib'))
            legacy.assert_not_called()

    def test_collection_failure_does_not_run_builder_or_change_page(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            page=self.prepare(root)
            original=page.read_bytes()
            with patch('update_all.subprocess.run', side_effect=subprocess.CalledProcessError(1,['python','collector.py'])) as child:
                self.assertEqual(update_all.main(['--project-root',str(root),'--bib','input.bib']),1)
            self.assertEqual(child.call_count,1)
            self.assertEqual(page.read_bytes(),original)
            self.assertFalse((root/'artifact_update_state.json').exists())

    def test_online_source_warns_when_local_notes_are_richer(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            self.prepare(root)
            (root/'pubs').mkdir()
            local=(root/'input.bib').read_text()
            (root/'pubs/hcaipub.bib').write_text(local)
            online=local.replace('note={artifact evaluated; badges: Available, Functional}', 'note={}')
            def fake_child(command,**kwargs):
                if 'collect_artifact_stats.py' in command[1]:
                    (root/'artifact_source.bib').write_text(online)
                else:
                    (root/'software_artifacts.generated.json').write_text('[]')
                    (root/'artifact_audit.json').write_text('{"status":"passed"}')
            output=io.StringIO()
            with patch('update_all.subprocess.run',side_effect=fake_child),contextlib.redirect_stdout(output):
                update_all.run(update_all.argument_parser().parse_args(['--project-root',str(root)]))
            self.assertIn('WARNING: the selected ONLINE bibliography differs',output.getvalue())
            self.assertIn('Available, Functional',output.getvalue())
            self.assertIn('--bib pubs/hcaipub.bib',output.getvalue())
            self.assertEqual((root/'artifact_source.bib').read_text(),online)

    def test_builder_failure_does_not_advance_success_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            page=self.prepare(root)
            (root/'artifact_source.bib').write_text('snapshot')
            state=root/'artifact_update_state.json'
            state.write_text('{"signature":"previous-success"}')
            old_state=state.read_bytes()
            original=page.read_bytes()
            with patch('update_all.subprocess.run',side_effect=[None,subprocess.CalledProcessError(1,['python','builder.py'])]):
                self.assertEqual(update_all.main(['--project-root',str(root),'--bib','input.bib']),1)
            self.assertEqual(state.read_bytes(),old_state)
            self.assertEqual(page.read_bytes(),original)

    def test_reject_source_output_collision(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            self.prepare(root)
            args=update_all.argument_parser().parse_args([
                '--project-root',str(root),'--bib','input.bib','--source-cache','input.bib'])
            with self.assertRaises(ValueError), patch('update_all.subprocess.run') as child:
                update_all.run(args)
            child.assert_not_called()


if __name__=='__main__':
    unittest.main()
