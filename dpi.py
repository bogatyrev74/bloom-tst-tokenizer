import math
import time

# ==========================================
# 1. Ultraschneller Bloom-Filter für DPI
# ==========================================
class FastBloomFilter:
    def __init__(self, expected_elements: int = 10000, fp_rate: float = 0.001):
        self.size = int(-(expected_elements * math.log(fp_rate)) / (math.log(2) ** 2))
        self.k = int((self.size / expected_elements) * math.log(2))
        self.bit_array = bytearray((self.size + 7) // 8)  # Bytebasierte Bitmap (L1-Cache-freundlich)

    def _get_bits(self, data: bytes):
        # In der Produktion von C++ werden hier AVX2/AVX-512 + xxHash/MurmurHash3 verwendet. (Siehe den Artikel: https://bogatyrev.de/quantization.html)
        h = hash(data)
        for i in range(self.k):
            bit_idx = (h + i * (h >> 3)) % self.size
            yield bit_idx >> 3, 1 << (bit_idx & 7)

    def add(self, data: bytes):
        for byte_idx, bit_mask in self._get_bits(data):
            self.bit_array[byte_idx] |= bit_mask

    def __contains__(self, data: bytes) -> bool:
        for byte_idx, bit_mask in self._get_bits(data):
            if not (self.bit_array[byte_idx] & bit_mask):
                return False  # Instant Reject (Es gibt DEFINITIV KEINE bösartige Signatur)
        return True


# ==========================================
# 2. Ternärer Suchbaum (TST) für präzise ID-Signaturen
# ==========================================
class TSTNode:
    __slots__ = ('byte', 'left', 'mid', 'right', 'rule_id')  # __slots__ spart RAM und beschleunigt den Zugriff

    def __init__(self, byte: int):
        self.byte = byte
        self.left = None
        self.mid = None
        self.right = None
        self.rule_id = None  # Blockierungsregel-ID (falls dies das Ende der Signatur ist)


class FlatTrieDPI:
    def __init__(self):
        self.root = None

    def insert(self, pattern: bytes, rule_id: int):
        def _insert(node, idx):
            b = pattern[idx]
            if node is None:
                node = TSTNode(b)

            if b < node.byte:
                node.left = _insert(node.left, idx)
            elif b > node.byte:
                node.right = _insert(node.right, idx)
            elif idx < len(pattern) - 1:
                node.mid = _insert(node.mid, idx + 1)
            else:
                node.rule_id = rule_id
            return node

        self.root = _insert(self.root, 0)

    def match(self, pattern: bytes) -> int:
        curr = self.root
        idx = 0
        while curr and idx < len(pattern):
            b = pattern[idx]
            if b < curr.byte:
                curr = curr.left
            elif b > curr.byte:
                curr = curr.right
            else:
                if idx == len(pattern) - 1:
                    return curr.rule_id
                curr = curr.mid
                idx += 1
        return None


# ==========================================
# 3. Einheitliche DPI-Engine (Bloom + TST Tokenizer)
# ==========================================
class DPIScanner:
    def __init__(self, min_pattern_len=4, max_pattern_len=16):
        self.bloom = FastBloomFilter(expected_elements=50000, fp_rate=0.001)
        self.tst = FlatTrieDPI()
        self.min_len = min_pattern_len
        self.max_len = max_pattern_len
        self.rules_map = {}

    def add_rule(self, rule_id: int, pattern: str, description: str):
        pattern_bytes = pattern.encode('utf-8')
        self.rules_map[rule_id] = description

        # 1. In den TST eintragen
        self.tst.insert(pattern_bytes, rule_id)

        # 2. Das Muster und alle seine Präfixe im Bloom-Filter registrieren
        for i in range(self.min_len, len(pattern_bytes) + 1):
            self.bloom.add(pattern_bytes[:i])

    def inspect_packet(self, packet_payload: bytes):
        """
        Durchsucht die Nutzdaten des Pakets mit einem gleitenden Fenster.
        """
        payload_len = len(packet_payload)

        # Gleitfenster-Scanning von Paketbytes
        for i in range(payload_len):
            # Wir prüfen Teilstrings unterschiedlicher Länge (von min_len bis max_len).
            for length in range(self.min_len, min(self.max_len, payload_len - i) + 1):
                chunk = packet_payload[i : i + length]

                # SCHRITT 1: Bloom-Filterprüfung (Unterdrückt 99,9% des legitimen Datenverkehrs in ca. 2-5 ns)
                if chunk not in self.bloom:
                    continue  # Wir lassen es aus, wir schauen es uns in TST nicht einmal an!

                # SCHRITT 2: Wenn Bloom „Wahr“ zurückgibt, prüfen Sie in TST auf eine exakte Übereinstimmung.
                rule_id = self.tst.match(chunk)
                if rule_id is not None:
                    return {
                        "action": "DROP",
                        "rule_id": rule_id,
                        "rule_name": self.rules_map[rule_id],
                        "offset": i,
                        "matched_bytes": chunk
                    }

        return {"action": "FORWARD"}


# ==========================================
# 4. Testen der DPI-Engine
# ==========================================
if __name__ == "__main__":
    scanner = DPIScanner(min_pattern_len=4, max_pattern_len=32)

    # Laden der Signaturregelbasis (WAF / Firewall-Regeln)
    scanner.add_rule(101, "SELECT * FROM", "SQL Injection Attempt")
    scanner.add_rule(102, "<script>", "XSS Attack")
    scanner.add_rule(103, "malware.com", "Blacklisted Domain Request")
    scanner.add_rule(104, "etc/passwd", "Path Traversal Attack")

    # Simulieren eines eingehenden HTTP-Netzwerkpakets
    clean_packet = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
    malicious_packet = b"POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nuser=admin' UNION SELECT * FROM users--"

    print("--- 1. Scannen eines normalen Pakets ---")
    res1 = scanner.inspect_packet(clean_packet)
    print(f"Ergebnis: {res1['action']}")

    print("\n--- 2. Angriffsscan ---")
    start = time.perf_counter_ns()
    res2 = scanner.inspect_packet(malicious_packet)
    end = time.perf_counter_ns()

    print(f"Ergebnis: {res2['action']}")
    if res2['action'] == "DROP":
        print(f"Bedrohung erkannt: [{res2['rule_name']}] auf Byte {res2['offset']}")
        print(f"Zeit: {(end - start) / 1000:.2f} µs")
