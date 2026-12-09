"""Rebuild summary statistics and report from existing evidence, without crawling."""
import argparse
from collections import Counter
import json
from pathlib import Path

from scan_discoveries import DEFAULT_OUTPUT, apply_reviews, render_outputs


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output',nargs='?',type=Path,default=DEFAULT_OUTPUT)
    parser.add_argument('--reviews',type=Path)
    args=parser.parse_args()
    output=args.output.resolve()
    data=json.loads((output/'findings.json').read_text(encoding='utf-8'))
    if args.reviews:apply_reviews(data['claims'],args.reviews)
    data['summary']['review_status_counts']=dict(Counter(c['review_status'] for c in data['claims']))
    render_outputs(output,data)
    summary=json.loads((output/'summary_statistics.json').read_text(encoding='utf-8'))
    print(json.dumps({'papers_with_summary':len(summary['papers']),
        'reported_count_sums_not_unique_discoveries':{key:('>= '+str(value['reported_count_sum']) if value['bound']=='at_least' else value['reported_count_sum']) for key,value in summary['totals'].items()},
        'distinct_evidence_linked_cve_ids':summary['cve_ids']},indent=2))


if __name__=='__main__':main()
