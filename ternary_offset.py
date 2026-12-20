def get_ternary_offset(depth):
    """
    Berechnet den Startindex in einem flachen Array für Token der Länge 'depth'.
    Verwendet die Formel für die Summe einer geometrischen Folge: (3^n - 1) / 2
    """
    return (3**depth - 1) // 2

# Beispiel: Konvertiere ein 3-stelliges Präfix (aus dem Alphabet {0, 1, 2}) in eine exakte ID in einem Array in O(1).
def encode_prefix_to_id(chars):
    # chars - ist eine Liste von Ziffern [c0, c1, c2], wobei jede Ziffer im Bereich (0, 1, 2) liegt.
    length = len(chars)
    offset = get_ternary_offset(length)

    # Wir berechnen den Wert in Base-3
    base3_val = sum(c * (3**i) for i, c in enumerate(chars))

    return offset + base3_val

# Länge 0 -> Offset 0
# Länge 1 -> Offset 1
# Länge 2 -> Offset 4
# Länge 3 -> Offset 13
