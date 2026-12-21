import datetime 
import json
import os
import sys

MEMORY_FILE = os.environ.get("MEMORY_FILE", "memory.jsonl")

def add(lesson):
    record = {"time": datetime.datetime.now().isoformat(timespec="seconds"),
            "lesson": lesson.strip()[:300]}
    
    with open(MEMORY_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(record)+"\n")


def recent(n=20):
    if not os.path.exists(MEMORY_FILE):
        return []
    with open(MEMORY_FILE, encoding="utf-8") as f:
        return [json.loads(line)["lesson"] for line in f if line.strip()][-n:]


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "add":
        add(" ".join(sys.argv[2:]))
        print("Saved.")
    elif len(sys.argv) == 2 and sys.argv[1] == "list":
        for i, lesson in enumerate(recent(1000), 1):
            print(f"{i}. {lesson}")
    else:
        print(__doc__)