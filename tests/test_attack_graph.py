# Tests for the attack graph. These check that each search finds the path it is supposed
# to, that the two searches really do disagree (the whole point of the example), and that
# blocking the one way in cuts every path.

import sys
import unittest
from pathlib import Path

# Let the tests find attack_graph.py in the src folder.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from attack_graph import (build_graph, bfs_fewest_steps, dijkstra_lowest_difficulty,
                          path_difficulty, EDGES, START, TARGET)


class AttackGraphTests(unittest.TestCase):
    def setUp(self):
        # Build the graph fresh before each test so one test can't affect another.
        self.graph = build_graph(EDGES)

    def test_bfs_finds_fewest_steps(self):
        # The fewest-steps route to the database is the 3-step path through the app server.
        path, _ = bfs_fewest_steps(self.graph, START, TARGET)
        self.assertEqual(path, ["Internet", "Web server", "App server", "Database"])

    def test_dijkstra_finds_lowest_difficulty(self):
        # The easiest route adds up to difficulty 8.
        path, cost, _ = dijkstra_lowest_difficulty(self.graph, START, TARGET)
        self.assertEqual(cost, 8)
        # And it must be no harder than the fewest-steps path, or it would not be the easiest.
        bfs_path, _ = bfs_fewest_steps(self.graph, START, TARGET)
        self.assertLessEqual(cost, path_difficulty(self.graph, bfs_path))

    def test_searches_disagree(self):
        # The example only makes its point if fewest-steps and easiest are different paths.
        bfs_path, _ = bfs_fewest_steps(self.graph, START, TARGET)
        dij_path, _, _ = dijkstra_lowest_difficulty(self.graph, START, TARGET)
        self.assertNotEqual(bfs_path, dij_path)
        self.assertLess(len(bfs_path), len(dij_path))   # the easiest path takes more steps

    def test_blocking_the_entry_host_cuts_all_paths(self):
        # The web server is the only way in from the internet, so patching it should
        # leave the attacker with no path at all.
        reduced = build_graph([e for e in EDGES if "Web server" not in (e[0], e[1])])
        reduced.setdefault(START, [])
        reduced.setdefault(TARGET, [])
        _, cost, _ = dijkstra_lowest_difficulty(reduced, START, TARGET)
        self.assertIsNone(cost)


if __name__ == "__main__":
    unittest.main()