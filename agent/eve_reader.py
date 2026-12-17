import json 
import os 
import time 

def follow(path, from_start=False):
    while not os.path.exists(path):
        print(f"Waiting for {path} ...")
        time.sleep(2)
        from_start = True 

    
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        if not from_start:
            f.seek(0, os.SEEK_END)
        
        buffer = ""
        while True:
            chunk = f.readline()
            if not chunk:
                time.sleep(0.5)
                yield None 
                continue 
            buffer += chunk
            if not buffer.endswith("\n"):
                continue
            yield buffer
            buffer = ""

def alert_batches(path, window_seconds=10, from_start=False):
    batch=[]
    first_seen = None
    for line in follow(path, from_start):
        if line:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            
            if event.get("event_type") == "alert":
                batch.append(event)
                if first_seen is None:
                    first_seen = time.time()
        if batch and time.time() - first_seen >= window_seconds:
            yield batch
            batch = []
            first_seen = None