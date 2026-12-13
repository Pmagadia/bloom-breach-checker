# Bloom Filter Breached-Password Checker

CS 469 project by Peterson Magadia. This repo tests three data structures from outside the course on real
cybersecurity tasks, and compares each with a structure from the course:

- **Bloom filter** — checks passwords against known breaches ([Have I Been Pwned](https://haveibeenpwned.com/Passwords)), vs. a hash table.
- **Trie / radix tree** — matches IP addresses to firewall rules by longest prefix, vs. a list search.
- **Graph search** — finds an attacker's path through a network, vs. tree traversal.

NIST SP 800-63B-4 says new passwords should be checked against a list of breached passwords. A Bloom filter does
that in a small fraction of the memory a hash table needs, in exchange for a small, predictable false-positive rate.

## Files

| File | What it does |
| --- | --- |
| `src/bloom_filter.py` | The Bloom filter: sizing, double hashing (Kirsch & Mitzenmacher, 2008), add and check |
| `src/collect_hashes.py` | Downloads breached password hashes from the Pwned Passwords range service |
| `src/benchmark.py` | Measures memory, lookup time, false positives, and false negatives |
| `src/plot_results.py` | Draws the benchmark charts in `results/` |
| `src/ip_trie.py` | Firewall rule lookup with a trie, radix node count, and a scale test vs. a list |
| `src/attack_graph.py` | Attack paths with breadth-first search and Dijkstra's algorithm, plus a patch analysis |
| `src/check_password.py` | Interactive demo: type a password and see if it is on the breach list |
| `tests/` | 8 tests: Bloom filter sizing and accuracy, and the two graph searches |

## How to run

```
pip install -r requirements.txt
python -m unittest discover -s tests -v    # 8 tests

python src/collect_hashes.py      # ~500 requests, under a minute
python src/benchmark.py           # 1 to 2 minutes
python src/plot_results.py
python src/ip_trie.py
python src/attack_graph.py
python src/check_password.py
```

The `data/` folder is not uploaded because the files are large; `collect_hashes.py` recreates it.

## Key results

- **Bloom filter:** at 1,000,000 real breached hashes, 1.20 MB vs. 114.55 MB for a hash table (about 95x less),
  no false negatives, and a measured false-positive rate within a few hundredths of a percent of theory.
- **Trie:** firewall lookups stayed near-constant (about 4–13 µs) as rules grew to 10,000, while a list grew to
  about 2,870 µs.
- **Attack graph:** breadth-first search and Dijkstra's algorithm found different paths (3 steps/difficulty 14 vs.
  5 steps/difficulty 8), showing the shortest route is not always the easiest.

## Privacy and ethics

The range service receives only the first 5 characters of a password's SHA-1 hash, so it never sees the password
or the full hash. The demo hashes passwords locally and never stores or sends them. These structures are dual-use:
only running them against systems you own or have permission to test is legitimate.