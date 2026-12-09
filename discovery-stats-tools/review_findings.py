"""Apply explicit human review decisions to an existing report without rescanning."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from scan_discoveries import apply_reviews, render_outputs, write_pdf_inventory


def review_existing(output,reviews):
    data=json.loads((output/'findings.json').read_text(encoding='utf-8'))
    apply_reviews(data['claims'],reviews)
    for row in data['papers'].values():
        row['metric_claims']=defaultdict(list)
        row.pop('conflicting_metrics',None)
    for claim in data['claims']:
        if claim['review_status']=='reviewed_rejected':continue
        for key in claim['paper_ids']:
            row=data['papers'][key]
            for metric in claim['metrics']:
                row['metric_claims'][metric['metric']].append({'value':metric['value'],'claim_id':claim['id'],
                    'review_status':claim['review_status']})
    for row in data['papers'].values():
        row['metrics_requiring_scope_review']=[key for key,values in row['metric_claims'].items()
                                             if len({item['value'] for item in values})>1]
    data['summary']['review_status_counts']=dict(Counter(c['review_status'] for c in data['claims']))
    if (output/'pdf_inventory.json').exists():
        inventory=json.loads((output/'pdf_inventory.json').read_text(encoding='utf-8'))
        data['summary']['pages_requiring_ocr_or_visual_review']=write_pdf_inventory(output,inventory)
    render_outputs(output,data)
    return data['summary']['review_status_counts']


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output',type=Path)
    parser.add_argument('reviews',type=Path)
    args=parser.parse_args()
    print(json.dumps(review_existing(args.output,args.reviews),indent=2))


if __name__=='__main__':main()
