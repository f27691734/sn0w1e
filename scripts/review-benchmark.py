"""Reproducible synthetic scheduling and archive experiments. No network and no model."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import resource
import sqlite3
import sys
import tempfile
import threading
import time
import uuid
import zipfile

clock = time.monotonic


def schedule(root, workers, batch):
    start = clock()
    lock = threading.Lock()
    jobs = ("a","b")
    done, sessions, events = set(), set(), []
    cancelled = ("b", 11)
    active = peak = 0
    def execute(row):
        nonlocal active, peak
        stage, job, i = row
        with lock:
            if (job,i) == cancelled or row in done:
                return
            if stage == "second":
                assert ("first",job,i) in done
            active += 1
            peak = max(peak,active)
        key = str(uuid.uuid4())
        path = root / key
        path.mkdir(mode=0o700)
        (path/"session").write_text(key)
        time.sleep(.012 if job=="a" else .008)
        assert (path/"session").read_text() == key
        with lock:
            active -= 1
            assert key not in sessions
            sessions.add(key)
            if row not in done:
                done.add(row)
                events.append((stage,job,clock()-start))
    # Interleave jobs within a stage. Replay a duplicate after its first commit.
    items = [(job, i) for i in range(12) for job in jobs]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for offset in range(0,len(items),batch):
            for stage in ("first","second"):
                list(pool.map(execute,[(stage,*item) for item in items[offset:offset+batch]]))
        execute(("second","a",0))
    assert len(done)==len(events)==len(sessions)==46
    assert {x[1] for x in events[:max(2,workers)]}==set(jobs)
    assert not any(t[1:]==cancelled for t in done)
    return dict(workers=workers,batch=batch,first_ms=round(1000*next(t for s,j,t in events if s=="second")),
                total_ms=round(1000*(clock()-start)),receipts=len(done),peak_active=peak,
                peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)


def capacity(root,count):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
    from app.code_review.archive import inspect,metadata
    from app.code_review.project import inventory_rows
    archive=root/"fixture.zip"
    dbpath=root/"rows.db"
    job=str(uuid.uuid4())
    with zipfile.ZipFile(archive,"w") as f:
        for i in range(count):
            f.writestr("sample/%d/f%d.py"%(i%8,i),"# sample\n")
    t=clock()
    with zipfile.ZipFile(archive) as f:
        entries=inspect(f,"auto")
        assert metadata(entries)["file_count"]==count
        modules,files=inventory_rows(job,entries)
        assert len(files)==count
    built=clock()
    for _ in range(2):
        with zipfile.ZipFile(archive) as f:
            assert f.read("sample/0/f0.py")==b"# sample\n"
    read=clock()
    db=sqlite3.connect(dbpath)
    db.execute("create table ledger(id text primary key,path text,status text)")
    db.executemany("insert into ledger values(:id,:path,:status)",files)
    db.commit()
    db.close()
    wrote=clock()
    db=sqlite3.connect(dbpath)
    assert db.execute("select count(*) from ledger where status='pending'").fetchone()[0]==count
    recovered=clock()
    exported=sum(len(json.dumps(row)) for row in db.execute("select * from ledger order by id"))
    db.close()
    return dict(entries=count,files=count,modules=len(modules),zip_bytes=archive.stat().st_size,
        inventory_ms=round((built-t)*1000),two_reopens_ms=round((read-built)*1000),
        sqlite_insert_ms=round((wrote-read)*1000),reopen_count_ms=round((recovered-wrote)*1000),
        sqlite_bytes=dbpath.stat().st_size,exported_bytes=exported,export_ms=round((clock()-recovered)*1000),
        peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--files",type=int,choices=[100,1000,10000,100000])
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        values=capacity(Path(tmp),args.files) if args.files else [schedule(Path(tmp),n,b) for n in (1,2,4) for b in (24,4)]
        print(json.dumps({"simulation":True,"results":values},ensure_ascii=False))
