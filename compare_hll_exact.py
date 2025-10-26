import sys
import re
import time
import math
import hashlib

LOG_PATH = "lms-stage-access.log"
IP_REGEX = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")


def load_ips_from_log(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            m = IP_REGEX.search(line)
            if not m:
                continue
            ip = m.group(0)
            try:
                parts = [int(p) for p in ip.split(".")]
            except ValueError:
                continue
            if all(0 <= p <= 255 for p in parts):
                yield ip


class HyperLogLog:
    def __init__(self, p=16):
        if p < 4 or p > 20:
            raise ValueError("p має бути в діапазоні [4, 20] (рекомендується 10..16).")
        self.p = p
        self.m = 1 << p
        self.registers = [0] * self.m
        if self.m == 16:
            self.alpha_m = 0.673
        elif self.m == 32:
            self.alpha_m = 0.697
        elif self.m == 64:
            self.alpha_m = 0.709
        else:
            self.alpha_m = 0.7213 / (1 + 1.079 / self.m)

    @staticmethod
    def _hash64(value):
        h = hashlib.sha256(value.encode("utf-8", errors="ignore")).digest()
        return int.from_bytes(h[:8], "big", signed=False)

    @staticmethod
    def _rho(x, max_width):
        return (max_width + 1) if x == 0 else (max_width - x.bit_length() + 1)

    def add(self, item):
        h = self._hash64(item)
        idx = h >> (64 - self.p)
        w = h & ((1 << (64 - self.p)) - 1)
        r = self._rho(w, 64 - self.p)
        if r > self.registers[idx]:
            self.registers[idx] = r

    def count(self):
        m = float(self.m)
        inv_sum = sum(2.0 ** -v for v in self.registers)
        zero_registers = self.registers.count(0)
        raw = self.alpha_m * (m * m) / inv_sum

        if raw <= 2.5 * m:
            if zero_registers != 0:
                return m * math.log(m / zero_registers)
            return raw

        if raw > (1 / 30.0) * (1 << 32):
            return - (1 << 32) * math.log(1 - (raw / (1 << 32)))

        return raw


def exact_count(ips):
    start = time.perf_counter()
    unique = len(set(ips))
    return unique, time.perf_counter() - start


def hll_count(ips, p=14):
    hll = HyperLogLog(p=p)
    start = time.perf_counter()
    for ip in ips:
        hll.add(ip)
    return hll.count(), time.perf_counter() - start


def format_table_row(name, exact_val, hll_val):
    return f"{name:30}{str(exact_val):>15}{str(hll_val):>15}"


def main(log_path):
    print(f"Зчитування IP з файлу: {log_path}")
    ips = list(load_ips_from_log(log_path))
    print(f"Зчитано валідних IP-адрес: {len(ips)}")

    exact_estimate, exact_time = exact_count(ips)
    hll_estimate, hll_time = hll_count(ips, p=14)

    rel_error = (abs(hll_estimate - exact_estimate) / exact_estimate) if exact_estimate else 0.0

    print("\nРезультати порівняння:")
    print(f"{'':30}{'Exact':>15}{'HyperLogLog':>15}")
    print("-" * 60)
    print(format_table_row("Унікальні елементи", exact_estimate, round(hll_estimate, 2)))
    print(format_table_row("Час виконання (сек.)", f"{exact_time:.4f}", f"{hll_time:.4f}"))
    print(format_table_row("Відносна похибка", f"{0.0:.6f}", f"{rel_error:.6f}"))
    print("-" * 60)
    print("Параметри HyperLogLog: p =", 14, " m =", 1 << 14)
    print("Примітка: HLL — ймовірнісна структура. Результат може мати похибку; для кращої точності збільште p (наприклад до 16).")


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) >= 2 else LOG_PATH
    if not path:
        print("Помилка: вкажіть шлях до лог-файлу як аргумент командного рядка.")
        print("Приклад: python compare_hll_exact.py /path/to/lms-stage-access.log")
        sys.exit(1)
    main(path)