import tempfile
import unittest
from pathlib import Path

from discovery_summary import SummaryBuilder


class SummaryTests(unittest.TestCase):
    def build(self,text,claims=None):
        data={'claims':claims or [],'papers':{'paper':{'titles':['Paper'],'pdfs':[]}}}
        builder=SummaryBuilder(data)
        builder.parse(text,{'kind':'pdf','path':str(Path('paper.pdf').absolute()),'page':1},['paper'])
        return builder.build()

    def cells(self,result):return result['papers'][0]['metrics']

    def test_new_unknown_and_statuses(self):
        result=self.build('Our tool has found 14 unknown cross-language vulnerabilities, with 11 confirmed, 8 CVEs assigned, and 8 fixed by developers.')
        cells=self.cells(result)
        self.assertEqual(cells['zero_days_found']['value'],14)
        self.assertEqual(cells['zero_days_confirmed']['value'],11)
        self.assertEqual(cells['zero_days_fixed']['value'],8)
        self.assertEqual(cells['cves_assigned']['value'],8)

    def test_known_cases_not_added_to_new(self):
        cells=self.cells(self.build('It has found 18 known and 24 new vulnerabilities, with 17 confirmed and 2 fixed.'))
        self.assertEqual(cells['zero_days_found']['value'],24)
        self.assertEqual(cells['zero_days_confirmed']['value'],17)

    def test_disjoint_language_counts_and_repeated_summary(self):
        text=('Our tool has enabled the discovery of 12 previously unknown multilingual vulnerabilities and 2 single-language ones, with 5 CVEs assigned. '
              'We found 12 new multilingual vulnerabilities and 2 new single-language vulnerabilities, of which 2 have been fixed.')
        cells=self.cells(self.build(text))
        self.assertEqual(cells['zero_days_found']['value'],14)
        self.assertEqual(cells['zero_days_fixed']['value'],2)

    def test_benchmark_and_prior_work_are_not_discoveries(self):
        result=self.build('We evaluated our patcher on 97 zero-day vulnerabilities from an existing dataset. '
                          'Prior work found 42 new vulnerabilities. We generated 500 synthetic vulnerabilities.')
        self.assertFalse(result['papers'])
        for text in ['Our evaluation of APPATCH on 97 zero-day vulnerabilities and 20 existing vulnerabilities shows promising results.',
                     'For example, while not executable in our study, VulDeePecker was used by the authors to have detected 4 new vulnerabilities on 3 projects.',
                     'PyRTFuzz was initially developed as a research prototype and showed promising results discovering bugs with over 60 new bugs found.']:
            with self.subTest(text=text):self.assertFalse(self.build(text)['papers'])

    def test_privacy_heading_and_taxonomy_not_issue_counts(self):
        for text in ['We found that 99 of them had been removed. 6 Privacy Non-Compliance of Rapid APIs APIs may collect user information.',
                     'We categorize them into four identified data leak types, database, network, location and account.']:
            with self.subTest(text=text):self.assertFalse(self.build(text)['papers'])

    def test_explicit_data_leak_cases(self):
        cells=self.cells(self.build('We discover 36 exploitable cases of such kind of data leak. At the time of writing, 16 of them have been confirmed by Google, Samsung, and Xiaomi.'))
        self.assertEqual(cells['privacy_issues_found']['value'],36)
        self.assertEqual(cells['privacy_issues_confirmed']['value'],16)

    def test_previously_unknown_bugs_are_zero_days(self):
        cells=self.cells(self.build('Our experiments revealed 61 new, demonstrably exploitable bugs.'))
        self.assertEqual(cells['zero_days_found']['value'],61)

    def test_privacy_units_not_conflated(self):
        cells=self.cells(self.build('We discovered 10 privacy issues in 6 apps. '
                        'For privacy issues, 12 developers or companies have confirmed our reports, 9 have fixed the issues.'))
        self.assertEqual(cells['privacy_issues_found']['value'],10)
        self.assertEqual(cells['privacy_developers_confirmed']['value'],12)
        self.assertEqual(cells['privacy_developers_fixed']['value'],9)
        self.assertNotIn('privacy_issues_confirmed',cells)
        self.assertNotIn('privacy_issues_fixed',cells)

    def test_app_numerator_not_population(self):
        cells=self.cells(self.build('We find that 294 of the 299 apps transmit LLM-bound user data that is not reflected in their privacy policy declarations.'))
        self.assertEqual(cells['privacy_apps_found']['value'],294)

    def test_patch_subset_and_project_stages(self):
        cells=self.cells(self.build('We identify 13 faulty patches that remain unfixed across 13 different projects; 7 have been confirmed by developers as zero-days.'))
        self.assertEqual(cells['zero_day_bad_patches_found']['value'],13)
        self.assertEqual(cells['zero_days_found']['value'],13)
        self.assertEqual(cells['bad_patch_projects_found']['value'],13)
        self.assertNotIn('bad_patch_projects_fixed',cells)
        self.assertNotIn('zero_day_bad_patches_fixed',cells)

    def test_conflicting_counts_are_not_max_or_sum(self):
        result=self.build('We found 12 new vulnerabilities. We found 14 new vulnerabilities.')
        self.assertEqual(self.cells(result)['zero_days_found']['state'],'conflicting')
        self.assertIsNone(result['totals']['zero_days_found']['reported_count_sum'])

    def test_cve_mentions_not_discovery_ids(self):
        result=self.build('We evaluated CVE-2020-12345, assigned in 2020, using a benchmark.')
        self.assertEqual(result['cve_ids'],[])
        result=self.build('PolyFuzz got 5 CVEs assigned: CVE-2022-34070 and CVE-2022-34072.')
        self.assertEqual(result['cve_ids'],['CVE-2022-34070','CVE-2022-34072'])
        result=self.build('Known vulnerabilities CVE-2020-12345. We found 12 new vulnerabilities.')
        self.assertEqual(result['cve_ids'],[])

    def test_rejected_claim_does_not_reappear(self):
        quote='We found 12 new vulnerabilities.'
        result=self.build(quote,[{'quote':quote,'paper_ids':['paper'],'review_status':'reviewed_rejected'}])
        self.assertFalse(result['papers'])

    def test_missing_is_not_zero(self):
        result=self.build('We found 12 new vulnerabilities.')
        self.assertIsNone(result['totals']['zero_days_fixed']['reported_count_sum'])

    def test_later_developer_acknowledgement_matches_new_bug_cohort(self):
        cells=self.cells(self.build('Our experiments revealed 61 new bugs. As of paper submission, 21 bugs have been mutually agreed upon and acknowledged by the developers.'))
        self.assertEqual(cells['zero_days_confirmed']['value'],21)

    def test_passive_new_cohort_with_followup_confirmation(self):
        text=('Table 10 summarizes the total of 14 new vulnerabilities discovered by PolyFuzz during our evaluation. '
              'We developed PoCs for these vulnerabilities and contacted the developers. '
              'All have been reported to the system vendors, and two of them have been confirmed and fixed.')
        cells=self.cells(self.build(text))
        self.assertEqual(cells['zero_days_found']['value'],14)
        self.assertEqual(cells['zero_days_confirmed']['value'],2)

    def test_privacy_paper_disclosure_context_without_repeating_privacy_word(self):
        data={'claims':[],'papers':{'paper':{'titles':['Janus: Security and Privacy Risks'],'pdfs':[]}}}
        builder=SummaryBuilder(data)
        builder.parse('For confirmed high-severity issues, we followed responsible disclosure; 12 developers or companies have confirmed our reports, 9 have fixed the issues.',
                      {'kind':'pdf','path':str(Path('paper.pdf').absolute()),'page':15},['paper'])
        cells=self.cells(builder.build())
        self.assertEqual(cells['privacy_developers_confirmed']['value'],12)
        self.assertEqual(cells['privacy_developers_fixed']['value'],9)

    def test_policy_violation_subset_not_unique_apps(self):
        cells=self.cells(self.build('We identified 1,328 policy violations among 786 skills. 694 of them are about privacy issues.'))
        self.assertEqual(cells['privacy_issues_found']['value'],694)
        self.assertNotIn('privacy_apps_found',cells)

    def test_fixed_examples_are_lower_bound_not_total(self):
        cells=self.cells(self.build('We discovered 36 data leaks. The two cases have been confirmed and patched by the security team of Google.'))
        self.assertEqual(cells['privacy_issues_fixed']['value'],2)
        self.assertEqual(cells['privacy_issues_fixed']['bound'],'at_least')

    def test_project_status_table_derives_entity_counts(self):
        text=('We found 8 new vulnerabilities. Table 5: New vulnerabilities discovered by Tool '
              'Subject #Fixed #Confirmed #Pending Alpha 1 2 1 Beta 0 0 2 Gamma 1 1 2 Total 2 3 5')
        cells=self.cells(self.build(text))
        self.assertEqual(cells['vulnerability_projects_found']['value'],3)
        self.assertEqual(cells['vulnerability_projects_confirmed']['value'],2)
        self.assertEqual(cells['vulnerability_projects_fixed']['value'],2)

    def test_bad_patched_cves_are_not_new_assigned_cves(self):
        text=('Table 7: Zero-day bad patches discovered by Tool and confirmed by maintainers.\n'
              'Bad-patched CVE Bug Type Project\nCVE-2023-12345 Input Validation Alpha\n'
              'CVE-2023-12346 Incorrect Control Flow Beta\nEnd of table.')
        result=self.build(text)
        self.assertEqual(result['cve_ids'],[])
        self.assertEqual(result['bad_patched_cve_ids'],['CVE-2023-12345','CVE-2023-12346'])
        self.assertEqual(self.cells(result)['bad_patch_projects_confirmed']['value'],2)


if __name__=='__main__':unittest.main()
