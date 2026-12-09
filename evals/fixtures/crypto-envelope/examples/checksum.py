import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    data = (HERE / "settings.json").read_bytes()
    print(hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    main()
