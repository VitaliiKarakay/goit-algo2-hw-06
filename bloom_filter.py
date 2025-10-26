import hashlib


class BloomFilter:
    def __init__(self, size=1000, num_hashes=3):
        if size <= 0 or num_hashes <= 0:
            raise ValueError("Size and number of hashes must be positive integers.")
        self.size = size
        self.num_hashes = num_hashes
        self.bit_array = [0] * size

    def _get_hashes(self, item):
        return [
            int(hashlib.md5((item + str(i)).encode()).hexdigest(), 16) % self.size
            for i in range(self.num_hashes)
        ]

    def add(self, item):
        for hash_index in self._get_hashes(item):
            self.bit_array[hash_index] = 1

    def contains(self, item):
        return all(self.bit_array[h] for h in self._get_hashes(item))


def check_password_uniqueness(bloom, passwords):
    results = {}
    for password in passwords:
        if bloom.contains(password):
            results[password] = "вже використаний"
        else:
            results[password] = "унікальний"
            bloom.add(password)
    return results


if __name__ == "__main__":
    bloom = BloomFilter()

    for password in ["password123", "admin123", "qwerty123"]:
        bloom.add(password)

    results = check_password_uniqueness(
        bloom, ["password123", "newpassword", "admin123", "guest"]
    )

    for password, status in results.items():
        print(f"Пароль '{password}' — {status}.")