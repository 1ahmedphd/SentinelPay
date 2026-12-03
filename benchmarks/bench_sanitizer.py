import sys, os, io, json, time, random, statistics, contextlib
sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else "."); random.seed(0)
from faker import Faker; Faker.seed(0)
from data.generate_synthetic_data import generate_transactions
from agents.data_sanitizer import DataSanitizer
txs=[json.dumps(t) for t in generate_transactions(10000)]
s=DataSanitizer(mode='regex'); lat=[]
with contextlib.redirect_stdout(io.StringIO()):
    t0=time.perf_counter()
    for t in txs:
        a=time.perf_counter(); out=s.sanitize_transaction(t); lat.append((time.perf_counter()-a)*1000)
    tot=time.perf_counter()-t0
print(f"records {len(txs)} total {tot:.2f}s  throughput {len(txs)/tot:.0f}/s  p50 {lat[len(lat)//2]:.3f}ms p95 {lat[int(len(lat)*.95)]:.3f}ms")
# correctness: how many raw PANs survive
leak=0
with contextlib.redirect_stdout(io.StringIO()):
    for raw in txs:
        pan=json.loads(raw)['pan']; 
        if pan in s.sanitize_transaction(raw): leak+=1
print("PANs left unmasked:",leak,"/",len(txs))
