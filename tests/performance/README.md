# Performance tests

`./build.ps1 performance` fills a throwaway tenant with made-up data (100,000 directory objects, 100,000 permission roots, 3.6 million
effective access rows) and checks the budgets of QA strategy section 7. It is not part of `ci`: run it alone, on a quiet machine.

- `A_COLL_14...`: a sample of each kind of root is refreshed on the full table, and the time for all 100,000 is worked out from it. A root
  that is a home folder and one that is a department folder are measured apart, because their cost differs about ninefold.
- `Graph_reads...`: 20 timed calls of each graph read; the 95th percentile must be 500 ms or less.
