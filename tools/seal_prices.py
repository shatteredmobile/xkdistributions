"""Split the phone stock data into a public part (no prices) and a sealed price file.

Usage: XK_PRICE_KEY=<key> python3 -I tools/seal_prices.py full.json public.json prices.txt

full.json   {"updated":..., "company":..., "units":[{..., "pr": price}]}
public.json same, with "pr" removed from every unit and "pv" (price version) added
prices.txt  base64(nonce16 | ciphertext | tag32) of {"v": updated, "pr": [price per unit]}
Only the order service (orders.xkdistributions.com) can open prices.txt.
"""
import base64, hashlib, hmac, json, os, sys

def mac(k, d):
    return hmac.new(k, d, hashlib.sha256).digest()

def seal(key: bytes, plain: bytes) -> str:
    nonce = os.urandom(16)
    k_enc, k_mac = mac(key, b"enc"), mac(key, b"mac")
    out = bytearray()
    for i in range(0, len(plain), 32):
        ks = mac(k_enc, nonce + (i // 32).to_bytes(4, "big"))
        out += bytes(a ^ b for a, b in zip(plain[i:i + 32], ks))
    ct = bytes(out)
    return base64.b64encode(nonce + ct + mac(k_mac, nonce + ct)).decode()

def main():
    src, pub_path, price_path = sys.argv[1:4]
    key = bytes.fromhex(os.environ["XK_PRICE_KEY"].strip())
    data = json.load(open(src))
    prices = []
    for u in data["units"]:
        p = u.pop("pr", None)
        prices.append(p if isinstance(p, (int, float)) and p > 0 else None)
    data["pv"] = data.get("updated", "")
    sealed = seal(key, json.dumps({"v": data["pv"], "pr": prices}, separators=(",", ":")).encode())
    assert all("pr" not in u for u in data["units"])
    pub = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    open(pub_path, "w").write(pub)
    open(price_path, "w").write(sealed + "\n")
    print(f"{len(prices)} units, {sum(p is not None for p in prices)} priced; public data has no prices")

if __name__ == "__main__":
    main()
