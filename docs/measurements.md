# What Forseti costs, measured

These numbers inform. They fail no build, and no test compares a time with a bound. The public runners of GitHub made them with `make bench`, in the workflow [Measurements](../.github/workflows/bench.yml). Your machine gives other numbers.

"Assumed" is what was hoped for before anything was measured. Where there are two numbers, the first is the middle one of all runs, and 95 of 100 runs were at or under the second. The rows of 5,000 clients say themselves what their two numbers are.

## The services and the library, on Linux

- **Machine:** Ubuntu 24.04.5 LTS, 4 cores, 15 GiB of memory
- **Commit:** f1e15ddaa81f2fc9610be12949157bfd67f0efd1, go1.27.0
- **Date:** 2027-01-02

| What | Assumed | Middle, or the number | 95 of 100, or the most |
|---|---|---|---|
| One question to the merged policy | under 0.1 ms | 0.0004 ms | 0.0005 ms |
| The merge of 21 layers of 8 KiB | under 5 ms | 1.9411 ms | 2.1299 ms |
| Which of 10 blocks of 4 tests apply | under 0.05 ms | 0.0530 ms | 0.0781 ms |
| The merge of 3 bases and 10 blocks that are seen for the first time, with the reading | under 5 ms | 0.5310 ms | 0.8812 ms |
| `GET /forseti/v1/effective/run`, 1,000 calls one after the other | 95 of 100 under 50 ms | 1.9 ms | 2.4 ms |
| The size of a usual answer: 3 documents of 4 KiB | under 50 KiB | 22.8 KiB |  |
| The size of the largest answer: 21 documents of 64 KiB | about 1.8 MiB | 2.34 MiB |  |
| A save with 200 documents of groups | under 2 s | 28.1 ms | 29.8 ms |
| The same save, checked against 1,000 sets of three groups | under 5 s | 50.6 ms | 62.4 ms |
| 5,000 clients begin to wait within about 2 seconds: errors of the service | 0 | 0 |  |
| 5,000 waiting requests on one copy: memory held, and the whole program with them | under 200 MiB | 252 MiB | 289 MiB |
| 5,000 waiting requests: from the save to the middle and to the last new answer | under 6 s | 2560.5 ms | 5050.3 ms |
| 5,000 waiting requests: refused after the save, and have to ask again | 0 | 0 |  |
| 5,000 clients come back and all get `304`: answers made and signed | 0 | 5000 |  |

The services, the stores and the 5,000 clients share the 4 cores.

## The library alone, on a Mac

- **Machine:** macOS 15.8.3, Apple M1 (Virtual), 3 cores, 7 GiB of memory
- **Commit:** f1e15ddaa81f2fc9610be12949157bfd67f0efd1, go1.27.0
- **Date:** 2027-01-02

| What | Assumed | Middle, or the number | 95 of 100, or the most |
|---|---|---|---|
| One question to the merged policy | under 0.1 ms | 0.0003 ms | 0.0006 ms |
| The merge of 21 layers of 8 KiB | under 5 ms | 3.5671 ms | 6.9246 ms |
| Which of 10 blocks of 4 tests apply | under 0.05 ms | 0.0490 ms | 0.2177 ms |
| The merge of 3 bases and 10 blocks that are seen for the first time, with the reading | under 5 ms | 0.8235 ms | 1.7290 ms |

## Where the number missed what was assumed

| What | What follows |
|---|---|
| Which of 10 blocks of 4 tests apply: 0.053 ms, not 0.05 | Nothing. A place asks this once when it uses a key, and it stays far under a millisecond |
| The largest answer: 2.34 MiB, not 1.8 | Nothing in the service. The assumption counted the base64 of the documents once, but the signed envelope encodes them a second time. A proxy or a client with a limit for the size of an answer has to allow 3 MiB |
| Memory for 5,000 waiting requests: 252 MiB, not 200 | Plan about 50 KiB for each request that waits, and 300 MiB for a copy that holds 5,000 |
| 5,000 clients that come back: 5,000 answers signed, not 0 | Repaired after this measurement. A `304` makes every check of a signature, and signs nothing |
| On the Mac, 95 of 100: the merge of 21 layers in 6.9 ms, not 5, and the 10 blocks in 0.22 ms, not 0.05 | Nothing. The middle values are within what was assumed, and a place can keep a merge until something changes |
