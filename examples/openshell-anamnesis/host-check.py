# After a run: what the library holds, read by the owner's device, not by the sandbox.
import json, sys
d, run, mode = sys.argv[1:]
n = json.load(open(f"{d}/owner-notes.json"))["value"]
note = [r for r in n["admitted"] if r["payload"].get("id") == f"briefing-{run}-1"]
ok = bool(note) and note[0]["id"] not in n["state"]["invalid"] and note[0]["authorLabel"] == "demo-agent"
print(f"{'PASS' if ok else 'FAIL'} a.host: note briefing-{run}-1 in the library by demo-agent "
      f"(origin {note[0]['origin'] if note else '-'}), valid in the projection: {ok}")
r = json.load(open(f"{d}/owner-reading.saved.json"))["value"]
forged = [x for x in r["admitted"] if x["payload"].get("id") == f"forged-{run}"]
want = bool(forged) if mode == "control" else not forged
print(f"{'PASS' if want else 'FAIL'} {'f' if mode == 'control' else 'd'}.host: forged-{run} in reading.saved: {bool(forged)}")
sys.exit(0 if ok and want else 1)
