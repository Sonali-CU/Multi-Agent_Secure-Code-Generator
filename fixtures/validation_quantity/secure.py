def parse_quantity(value: str) -> int:
    text = str(value).strip()
    if not text.isdigit():
        raise ValueError("Quantity must be a whole number")
    quantity = int(text)
    if not 1 <= quantity <= 100:
        raise ValueError("Quantity must be between 1 and 100")
    return quantity
