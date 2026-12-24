"""Check saved event log using simulator replay; expected head supplied by reviewer."""
import argparse,json
from pathlib import Path
from ric import load,replay,MAX_BYTES,MAX_SESSION_EVENTS,Invalid,Hold
MAX_REPLAY_EVENTS=MAX_SESSION_EVENTS

def read_events(path):
    events=[]
    with path.open("rb") as f:
        while True:
            line=f.readline(MAX_BYTES+2)
            if not line: break
            if len(line)>MAX_BYTES+1: raise Invalid("event_line_too_large")
            if not line.endswith(b"\n"): raise Invalid("event_line_missing_lf")
            if len(events)>=MAX_REPLAY_EVENTS: raise Invalid("replay_event_count_limit")
            events.append(load(line[:-1].decode("utf-8",errors="strict")))
    return events

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("log",type=Path); p.add_argument("--head",required=True)
    a=p.parse_args()
    try:
        events=read_events(a.log)
        s=replay(events,a.head)
    except (Invalid,Hold,ValueError,TypeError,KeyError,AttributeError,IndexError,RecursionError,UnicodeError,OSError) as e:
        reason=str(e) if isinstance(e,(Invalid,Hold)) else "invalid_or_unreadable_log"
        print(json.dumps({"status":"FAIL","reason":reason},sort_keys=True))
        return 1
    print(json.dumps(s.summary(),indent=2,sort_keys=True))
    return 0
if __name__=="__main__": raise SystemExit(main())
