"""Finding attack paths through a network with breadth-first search and Dijkstra's algorithm.

I model a small network as a graph. Each node is a host, and each edge is a step an
attacker could take to move from one host to the next, like phishing a developer or
reusing a stolen password. Once the network is a graph, the question "how could an
attacker get from the internet to the database?" is just a graph search
(Sheyner et al., 2002).

I run two different searches, because "best path" can mean two things:
  - Breadth-first search (BFS) finds the path with the fewest steps. It checks the
    start, then everything one step away, then everything two steps away, and so on,
    so the first time it reaches the target it has used the fewest steps. Time: O(V + E).
  - Dijkstra's algorithm finds the path with the lowest total difficulty. Each edge has
    a difficulty weight, and Dijkstra always looks at the cheapest host it has reached
    so far, using a priority queue (a heap) to keep track. Time: O(E log V).

This is the graph version of the course's trees. A tree has exactly one path between any
two nodes, so tree traversal never has to choose a path. A real network is a graph with
many paths and loops, so I need a search to find the best one.

Usage:
    python src/attack_graph.py
"""

import heapq               # the priority queue (min-heap) Dijkstra needs
from collections import deque   # a fast first-in-first-out queue for BFS

# The network. Each edge is (from, to, difficulty, how).
# Difficulty is a rough 1-to-10 score: 1 is easy for an attacker (a known exploit or a
# reused password) and 10 is hard (needs a new exploit or luck). I made these numbers up
# to show the method; they are not measured from a real network.
EDGES = [
    ("Internet", "Web server", 2, "exploit public web vulnerability"),
    ("Web server", "App server", 3, "server-side request forgery"),
    ("App server", "Database", 9, "crack the hardened database credentials"),
    ("Web server", "Employee laptop", 2, "phishing a developer"),
    ("Employee laptop", "File server", 1, "mounted network share"),
    ("Employee laptop", "Domain controller", 8, "dump cached credentials"),
    ("File server", "Domain controller", 2, "service account on the share"),
    ("File server", "Database", 6, "backup files with credentials"),
    ("Domain controller", "Database", 1, "domain admin owns everything"),
]
START = "Internet"     # where the attacker begins
TARGET = "Database"    # what the attacker is trying to reach


def build_graph(edges):
    """Turn the list of edges into a lookup: graph[host] = list of moves out of that host."""
    graph = {}
    for src, dst, weight, how in edges:
        graph.setdefault(src, []).append((dst, weight, how))
        graph.setdefault(dst, [])   # add the destination too, so every host is in the graph
    return graph


def bfs_fewest_steps(graph, start, target):
    """Find the path that reaches the target in the fewest steps.

    BFS treats every edge as one step. It uses a queue, so it always explores the
    closest hosts first. The first time it reaches the target is therefore by a
    shortest (fewest-steps) path.
    """
    queue = deque([start])          # hosts waiting to be explored, closest first
    came_from = {start: None}       # came_from[x] = the host I reached x from
    nodes_expanded = 0
    while queue:
        node = queue.popleft()      # take the next-closest host
        nodes_expanded += 1
        if node == target:
            break                   # reached the goal, and by the fewest steps
        for neighbor, _weight, _how in graph[node]:
            if neighbor not in came_from:   # skip hosts I have already reached
                came_from[neighbor] = node  # remember how I got here, to rebuild the path later
                queue.append(neighbor)
    return rebuild_path(came_from, start, target), nodes_expanded


def dijkstra_lowest_difficulty(graph, start, target):
    """Find the path with the lowest total difficulty.

    Dijkstra is like BFS but it adds up edge weights instead of counting steps. A heap
    always hands back the cheapest host reached so far, so once the target comes off the
    heap, I know its cheapest route.
    """
    best_cost = {start: 0}          # best_cost[x] = cheapest total difficulty found to reach x
    came_from = {start: None}
    heap = [(0, start)]             # (cost so far, host), ordered cheapest-first by the heap
    nodes_expanded = 0
    while heap:
        cost, node = heapq.heappop(heap)        # the cheapest host not yet settled
        if cost > best_cost.get(node, float("inf")):
            continue                # I already found a cheaper way here, so skip this copy
        nodes_expanded += 1
        if node == target:
            break                   # the target is settled, so this is its cheapest route
        for neighbor, weight, _how in graph[node]:
            new_cost = cost + weight             # cost to reach the neighbor through this host
            if new_cost < best_cost.get(neighbor, float("inf")):
                best_cost[neighbor] = new_cost   # found a cheaper way to the neighbor
                came_from[neighbor] = node
                heapq.heappush(heap, (new_cost, neighbor))
    return rebuild_path(came_from, start, target), best_cost.get(target), nodes_expanded


def rebuild_path(came_from, start, target):
    """Walk the came_from trail backward from the target to the start, then flip it."""
    if target not in came_from:
        return None                 # the target was never reached
    path = []
    node = target
    while node is not None:          # follow the breadcrumbs back to the start
        path.append(node)
        node = came_from[node]
    path.reverse()                  # I built it backward, so reverse it to go start -> target
    return path


def edge_detail(graph, src, dst):
    """Look up the difficulty and description of the move from src to dst."""
    for neighbor, weight, how in graph[src]:
        if neighbor == dst:
            return weight, how
    return None, None


def path_difficulty(graph, path):
    """Add up the difficulty of every step in a path."""
    if not path:
        return None
    return sum(edge_detail(graph, a, b)[0] for a, b in zip(path, path[1:]))


def show_path(graph, path):
    """Print a path step by step, with the difficulty of each move and the totals."""
    if not path:
        print("    (no path: the target cannot be reached)")
        return
    total = 0
    for a, b in zip(path, path[1:]):    # zip pairs each host with the next one: the steps
        weight, how = edge_detail(graph, a, b)
        total += weight
        print(f"    {a} -> {b}  (difficulty {weight}: {how})")
    print(f"    Steps: {len(path) - 1}    Total difficulty: {total}")


def main():
    graph = build_graph(EDGES)
    print(f"Network: {len(graph)} hosts, {len(EDGES)} possible attacker moves.")
    print(f"Goal: reach {TARGET} starting from {START}.\n")

    # Fewest steps
    bfs_path, bfs_expanded = bfs_fewest_steps(graph, START, TARGET)
    print(f"Breadth-first search (fewest steps), expanded {bfs_expanded} nodes:")
    show_path(graph, bfs_path)

    # Lowest difficulty
    dij_path, dij_cost, dij_expanded = dijkstra_lowest_difficulty(graph, START, TARGET)
    print(f"\nDijkstra (lowest difficulty = {dij_cost}), expanded {dij_expanded} nodes:")
    show_path(graph, dij_path)

    # The point of running both: the fewest-steps path is not always the easiest one.
    bfs_difficulty = path_difficulty(graph, bfs_path)
    if bfs_path != dij_path:
        print(f"\nThe two searches disagree. The fewest-steps path takes {len(bfs_path) - 1} steps "
              f"but adds up to difficulty {bfs_difficulty}. The easiest path takes {len(dij_path) - 1} "
              f"steps at difficulty {dij_cost}: an attacker willing to take more steps has an easier route. "
              f"A defender who only counts hops would miss it.")

    # Now the defender's view: if I could fix one host, which one helps most? I remove each
    # host in turn and see how much harder the attacker's easiest path becomes.
    print("\nPatching one host (removing it from the graph) and re-checking the easiest path:")
    print(f"{'Patched host':<20} {'New easiest path difficulty':>28}")
    print("-" * 50)
    base = dij_cost
    for host in graph:
        if host in (START, TARGET):
            continue                # it makes no sense to "patch" the internet or the target
        # Rebuild the graph without this host (drop every edge that touches it).
        reduced = build_graph([e for e in EDGES if e[0] != host and e[1] != host])
        reduced.setdefault(START, [])
        reduced.setdefault(TARGET, [])
        _, cost, _ = dijkstra_lowest_difficulty(reduced, START, TARGET)
        label = "no path (blocked)" if cost is None else f"{cost}  (was {base})"
        print(f"{host:<20} {label:>28}")


if __name__ == "__main__":
    main()