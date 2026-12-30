CyberMind Sample Incident Suite (20 Cases)
==========================================

Arrangement:
  Cases 01 - 07 : SAFE (25 normal lines/file = 150 events/case, 0 suspicious, 0 gaps, 0 skew)
  Cases 08 - 13 : SUS (False Positive) (26 lines/file = 156 events/case: normal + noise + benign-context FP alerts, 0 critical/high)
  Cases 14 - 20 : MALICIOUS (28 lines/file = 168 events/case: normal + noise + sus + full multi-stage attack + EventID 1102/7045)

Verified Engine Results:
  Case 01 - SAFE                   | OK   | level=safe     | lines=150 | noise=15 | sus= 0 (C=0 H=0 M=0) | gaps= 0 | skew=False | claims=0
  Case 02 - SAFE                   | OK   | level=safe     | lines=150 | noise=12 | sus= 0 (C=0 H=0 M=0) | gaps= 0 | skew=False | claims=0
  Case 03 - SAFE                   | OK   | level=safe     | lines=150 | noise=10 | sus= 0 (C=0 H=0 M=0) | gaps= 0 | skew=False | claims=0
  Case 04 - SAFE                   | OK   | level=safe     | lines=150 | noise=13 | sus= 0 (C=0 H=0 M=0) | gaps= 0 | skew=False | claims=0
  Case 05 - SAFE                   | OK   | level=safe     | lines=150 | noise=16 | sus= 0 (C=0 H=0 M=0) | gaps= 0 | skew=False | claims=0
  Case 06 - SAFE                   | OK   | level=safe     | lines=150 | noise=12 | sus= 0 (C=0 H=0 M=0) | gaps= 0 | skew=False | claims=0
  Case 07 - SAFE                   | OK   | level=safe     | lines=150 | noise=11 | sus= 0 (C=0 H=0 M=0) | gaps= 0 | skew=False | claims=0
  Case 08 - SUS (False Positive)   | OK   | level=warning  | lines=156 | noise=18 | sus= 5 (C=0 H=0 M=5) | gaps= 0 | skew=False | claims=3
  Case 09 - SUS (False Positive)   | OK   | level=warning  | lines=156 | noise=11 | sus= 5 (C=0 H=0 M=5) | gaps= 0 | skew=False | claims=3
  Case 10 - SUS (False Positive)   | OK   | level=warning  | lines=156 | noise=13 | sus= 5 (C=0 H=0 M=5) | gaps= 0 | skew=False | claims=3
  Case 11 - SUS (False Positive)   | OK   | level=warning  | lines=156 | noise=15 | sus= 5 (C=0 H=0 M=5) | gaps= 0 | skew=False | claims=3
  Case 12 - SUS (False Positive)   | OK   | level=warning  | lines=156 | noise=16 | sus= 5 (C=0 H=0 M=5) | gaps= 0 | skew=False | claims=3
  Case 13 - SUS (False Positive)   | OK   | level=warning  | lines=156 | noise=18 | sus= 5 (C=0 H=0 M=5) | gaps= 0 | skew=False | claims=3
  Case 14 - MALICIOUS              | OK   | level=critical | lines=168 | noise=14 | sus=17 (C=2 H=9 M=6) | gaps= 4 | skew=False | claims=6
  Case 15 - MALICIOUS              | OK   | level=critical | lines=168 | noise=15 | sus=17 (C=2 H=9 M=6) | gaps= 4 | skew=False | claims=6
  Case 16 - MALICIOUS              | OK   | level=critical | lines=168 | noise=10 | sus=17 (C=2 H=9 M=6) | gaps= 4 | skew=False | claims=6
  Case 17 - MALICIOUS              | OK   | level=critical | lines=168 | noise=17 | sus=17 (C=2 H=9 M=6) | gaps= 4 | skew=False | claims=6
  Case 18 - MALICIOUS              | OK   | level=critical | lines=168 | noise=15 | sus=17 (C=2 H=9 M=6) | gaps= 4 | skew=False | claims=6
  Case 19 - MALICIOUS              | OK   | level=critical | lines=168 | noise=18 | sus=17 (C=2 H=9 M=6) | gaps= 4 | skew=False | claims=6
  Case 20 - MALICIOUS              | OK   | level=critical | lines=168 | noise=16 | sus=17 (C=2 H=9 M=6) | gaps= 4 | skew=False | claims=6
