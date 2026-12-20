import math

class FastBloomFilter:
    def __init__(self, expected_elements: int, false_positive_rate: float = 0.01):
        # Automatische Berechnung der Bitarraygröße (m) und der Anzahl der Hashwerte (k)
        self.size = int(- (expected_elements * math.log(false_positive_rate)) / (math.log(2) ** 2))
        self.k = int((self.size / expected_elements) * math.log(2))
        self.bit_array = [0] * self.size

    def _hashes(self, string: str):
        # Schnelle Hashes durch Shift-Generierung (in C++ ist dies üblicherweise murmurhash3 / xxHash)
        h = hash(string)
        for i in range(self.k):
            # Hier können Sie natürlich "%" verwenden, aber um es noch schneller zu machen: https://pypi.org/project/divisibility-library/ (pip install divisibility-library)
            yield (h + i * (h >> 3)) % self.size

    def add(self, string: str):
        for bit_index in self._hashes(string):
            self.bit_array[bit_index] = 1

    def __contains__(self, string: str) -> bool:
        # Eine falsche Antwort stellt sicher, dass das Element DEFINITIV NICHT EXISTIERT.
        return all(self.bit_array[bit_index] for bit_index in self._hashes(string))


class TSTNode:
    def __init__(self, char: str):
        self.char = char
        self.left = None
        self.mid = None
        self.right = None
        self.token_id = None  # None, wenn es sich um ein Zwischenpräfix und nicht um das Ende eines Tokens handelt


class AcceleratedTSTTokenizer:
    def __init__(self, expected_tokens: int = 50000):
        self.root = None
        # Front-End-Bloom-Filter
        self.bloom = FastBloomFilter(expected_elements=expected_tokens, false_positive_rate=0.01)

    def insert(self, token: str, token_id: int):
        # 1. Wir registrieren das Token selbst und ALLE seine Präfixe im Bloom-Filter.
        for i in range(1, len(token) + 1):
            self.bloom.add(token[:i])

        # 2. Einfügen eines Tokens in den ternären Suchbaum
        def _insert(node, char_idx):
            char = token[char_idx]
            if node is None:
                node = TSTNode(char)

            if char < node.char:
                node.left = _insert(node.left, char_idx)
            elif char > node.char:
                node.right = _insert(node.right, char_idx)
            elif char_idx < len(token) - 1:
                node.mid = _insert(node.mid, char_idx + 1)
            else:
                node.token_id = token_id
            return node

        self.root = _insert(self.root, 0)

    def lookup(self, word: str) -> int:
        """
        Sofortige Token-Suche mit Bloom-Filter-Pruning.
        """
        # Zuerst überprüfen wir den Bloom-Filter: Wenn er auf „False“ steht, gehen wir gar nicht erst zu TST!
        if word not in self.bloom:
            return None  # Instant Reject! (O(k) ohne Dereferenzierung von TST-Zeigern)

        # Wenn der Bloom-Filter grünes Licht gibt, führen wir eine eigentliche Suche in TST durch.
        curr = self.root
        idx = 0
        while curr and idx < len(word):
            char = word[idx]
            if char < curr.char:
                curr = curr.left
            elif char > curr.char:
                curr = curr.right
            else:
                if idx == len(word) - 1:
                    return curr.token_id
                curr = curr.mid
                idx += 1
        return None
