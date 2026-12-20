import json 
import os 
import time 

# A log generator
def follow(path, from_start=False):
    # Waits until suricata creates a log file (eve.json)
    while not os.path.exists(path):
        print(f"Waiting for {path} ...")
        time.sleep(5)
        from_start = True 
    
    # Open the log file
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        # Start from the end (read new events)
        if not from_start:
            f.seek(0, os.SEEK_END)
        
        # Read the event log from the opened file. 
        # The reader may read the line before Suricata finishes it, therefore we create chunks.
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

# Alert batch generator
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