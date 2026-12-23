"""Lessons from the human analyst (table "lessons" in the database).

Usage:  docker compose exec commander python administrator/memory.py add <lesson>
        docker compose exec commander python administrator/memory.py list
"""
import sys

import db

def add(lesson):
    db.add_lesson(lesson.strip()[:300], source="human")


def recent(n=20):
    return db.recent_lessons(n)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "add":
        add(" ".join(sys.argv[2:]))
        print("Saved.")
    elif len(sys.argv) == 2 and sys.argv[1] == "list":
        for i, lesson in enumerate(recent(1000), 1):
            print(f"{i}. {lesson}")
    else:
        print(__doc__)