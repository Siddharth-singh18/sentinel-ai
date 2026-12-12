"""Process durable ingestion jobs, committing detection and completion together."""

import json
import logging
import time

from .store import audit, database, ingest, now, setup

logger = logging.getLogger("sentinel.worker")


def process_one():
    with database(True) as db:
        job = db.execute("""SELECT * FROM ingestion_jobs
            WHERE status='queued' AND available<=? ORDER BY created LIMIT 1""", (now(),)).fetchone()
        if job is None:
            return False

        db.execute("SAVEPOINT ingestion")
        try:
            result = [ingest(db, job["tenant"], event) for event in json.loads(job["payload"])]
            total = sum(not item["duplicate"] for item in result)
            audit(db, job["tenant"], job["actor"], "events.ingested.async", str(total))
        except Exception:
            db.execute("ROLLBACK TO ingestion")
            db.execute("RELEASE ingestion")
            attempts = job["attempts"] + 1
            logger.exception("Ingestion job %s failed (attempt %s)", job["id"], attempts)
            db.execute("""UPDATE ingestion_jobs SET attempts=?,status=?,available=?
                WHERE id=? AND tenant=?""",
                (attempts, "failed" if attempts >= 3 else "queued", now()+2**attempts, job["id"], job["tenant"]))
        else:
            db.execute("RELEASE ingestion")
            db.execute("""UPDATE ingestion_jobs SET status='completed',result=?,payload=NULL,attempts=attempts+1
                WHERE id=? AND tenant=?""", (json.dumps(result), job["id"], job["tenant"]))
        return True


def main():
    logging.basicConfig(level=logging.INFO)
    with database() as db:
        setup(db)
    logger.info("Ingestion worker ready")
    while True:
        try:
            processed = process_one()
        except Exception:
            logger.exception("Worker could not access the queue")
            processed = False
        if not processed:
            time.sleep(1)


if __name__ == "__main__":
    main()
