import math
import re
from collections import Counter
from statistics import mean, pstdev

from .store import bucket, now, rows


def retrieve(db, tenant, query, limit=4):
    query_terms = set(re.findall(r"[a-z0-9]+", query.lower()))
    documents = rows(db, "SELECT id,title,body FROM documents WHERE tenant=? ORDER BY created DESC LIMIT 500", (tenant,))
    chunks = []
    for doc in documents:
        words = doc["body"].split()
        for index in range(0, len(words), 140):
            body = " ".join(words[max(0, index-20):index+140])
            counts = Counter(re.findall(r"[a-z0-9]+", (doc["title"] + " " + body).lower()))
            chunks.append(({**doc, "body": body, "chunk": index//140+1}, counts))
    frequencies = Counter(term for _, counts in chunks for term in query_terms if term in counts)
    results = []
    for chunk, counts in chunks:
        score = sum(math.log(1+(len(chunks)-frequencies[t]+0.5)/(frequencies[t]+0.5)) *
                    (counts[t]*2.2/(counts[t]+1.2)) for t in query_terms if t in counts)
        if score:
            results.append({**chunk, "score": round(score, 3)})
    return sorted(results, key=lambda item: -item["score"])[:limit]


def activity_model(db, tenant):
    end = int(now() // 600) * 600
    buckets = {int(item["bucket"]): item["total"] for item in rows(db, f"""
        SELECT {bucket(db,"timestamp","600")}*600 AS bucket,count(*) AS total FROM events
        WHERE tenant=? AND timestamp>=? AND timestamp<? GROUP BY bucket""", (tenant,end-86400,end))}
    training = [buckets.get(time, 0) for time in range(end-86400, end-7200, 600)]
    evaluation = [buckets.get(time, 0) for time in range(end-7200, end, 600)]
    center = mean(training)
    spread = max(pstdev(training), 1)
    scored = [{"timestamp": end-7200+i*600, "count": count,
               "score": round(abs(count-center)/spread, 2)} for i,count in enumerate(evaluation)]
    return {"name": "Event volume baseline", "version": "1.0", "algorithm": "Rolling Z-score",
            "training_windows": len(training), "evaluation_windows": scored, "mean": round(center, 2),
            "standard_deviation": round(spread, 2), "threshold": 3,
            "signals": sum(item["score"] >= 3 for item in scored),
            "status": "Monitoring" if any(training) else "Awaiting telemetry"}
