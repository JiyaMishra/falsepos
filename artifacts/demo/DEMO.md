<!--
Put your demo video link here. Recommended: an UNLISTED YouTube link or a
Loom link (Google Drive links have caused access problems for reviewers in
past years; avoid them if possible). Keep the video short: 2-3 minutes.

HARD FREEZE: the repo becomes read-only at 06:00 sharp, with no grace period.
Commit this link well before 06:00. Anything not pushed by then, including
this link, is not evaluated.
-->

Demo video: [ProofPath_demo.mp4](ProofPath_demo.mp4) (2 min 57 s, 1080p, voiceover; open it in this folder on GitHub and press play, or download it)

## What the video shows

Only the organisers' synthetic package and team-created synthetic data are used.

| Time | Finding | Scenario | Recommendation |
|---|---|---|---|
| 0:00 | | Problem, and the idea: check every route into the flagged line | |
| 0:30 | `T35-FLT-001` | Upstream control: both routes pass an access policy first | False positive |
| 1:00 | `T35-FLT-006` | Dead code: no entry point reaches the flagged SQL | False positive |
| 1:15 | `T35-TIX-008` | Externalized secret: the token is read from configuration | False positive |
| 1:35 | `T35-TIX-007` | Real issue: one of two routes skips the ownership check | True positive |
| 2:15 | `T35-LAB-006` | Insufficient evidence: the deciding class is not in the snapshot | Needs review |
| 2:40 | `T35-FLT-008` | Contradictory evidence: environment variable in prod, literal fallback elsewhere | Needs review |
| 3:05 | `CASE-006` | Live flip: add the missing check in memory, re-analyse | True positive → False positive |
| 3:40 | | Analyst override with a note, audit trail "chain verified", evidence report export | |

## Run it yourself

```bash
make install && make run          # http://localhost:8080
# or
docker compose up --build -d      # http://127.0.0.1:8080
```

Click **Load demo data**, then open any finding above from **Findings**.
