import json,collections,os,sys
H=os.path.dirname(os.path.abspath(__file__))
for cell in sys.argv[1:]:
    c=collections.Counter(); served=collections.Counter(); ssn=collections.Counter()
    for n in range(1,6):
        d=os.path.join(H,'runs','%s-%d'%(cell,n))
        rep=json.load(open(os.path.join(d,'checker-report.json')))[0]
        for x in rep['constraints']:
            if x['status']=='fail': c[x['id']]+=1
        for v in rep['violations']:
            if not v['code'].startswith('constraint:'): c[v['code']]+=1
        for l in open(os.path.join(d,'events.jsonl')):
            m=json.loads(l).get('metadata',{})
            if 'username' in m: served[m['username']['value']]+=1
            if 'SignedSubjectNameID' in m: ssn[m['SignedSubjectNameID']['value']]+=1
    print(cell,'fail',dict(c),'| served',dict(served),'| signed',dict(ssn))
