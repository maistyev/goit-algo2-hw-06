import json
import hashlib
import time
from typing import List, Generator, Tuple
import math


class HyperLogLog:
    """
    Реалізація алгоритму HyperLogLog для наближеного підрахунку унікальних елементів.
    
    HyperLogLog використовує ймовірнісний підхід, базуючись на спостереженні,
    що максимальна кількість послідовних нулів у хеші елементів корелює
    з кількістю унікальних елементів.
    
    Атрибути:
        p: Кількість бітів для індексування регістрів (точність)
        m: Кількість регістрів (2^p)
        registers: Масив регістрів для зберігання максимальних значень
        alpha: Корекційний коефіцієнт для оцінки
    """
    
    def __init__(self, p: int = 14):
        """
        Ініціалізація HyperLogLog.
        
        Args:
            p: Кількість бітів для індексування (4 <= p <= 16)
               Більше p = більша точність, але більше пам'яті
               Стандартна похибка ≈ 1.04 / sqrt(m)
        """
        if not 4 <= p <= 16:
            raise ValueError("p має бути в діапазоні [4, 16]")
        
        self.p = p
        self.m = 1 << p  # 2^p регістрів
        self.registers = [0] * self.m
        
        # Корекційний коефіцієнт alpha_m для зменшення систематичної похибки
        if self.m == 16:
            self.alpha = 0.673
        elif self.m == 32:
            self.alpha = 0.697
        elif self.m == 64:
            self.alpha = 0.709
        else:
            self.alpha = 0.7213 / (1 + 1.079 / self.m)
    
    def _hash(self, item: str) -> int:
        """
        Генерує 64-бітний хеш для елемента.
        
        Args:
            item: Елемент для хешування
            
        Returns:
            64-бітне ціле число
        """
        hash_bytes = hashlib.sha256(item.encode('utf-8')).digest()
        # Беремо перші 8 байтів для 64-бітного хешу
        return int.from_bytes(hash_bytes[:8], byteorder='big')
    
    def _count_leading_zeros(self, value: int, max_bits: int = 64) -> int:
        """
        Підраховує кількість ведучих нулів у бінарному представленні + 1.
        
        Це ключова операція HyperLogLog - позиція першої одиниці
        використовується для оцінки кардинальності.
        
        Args:
            value: Значення для аналізу
            max_bits: Максимальна кількість бітів
            
        Returns:
            Позиція першого біта, що дорівнює 1 (починаючи з 1)
        """
        if value == 0:
            return max_bits + 1
        
        # Підраховуємо позицію першої одиниці справа
        position = 1
        while (value & 1) == 0 and position <= max_bits:
            value >>= 1
            position += 1
        
        return position
    
    def add(self, item: str) -> None:
        """
        Додає елемент до HyperLogLog.
        
        Args:
            item: Елемент для додавання
        """
        # Отримуємо хеш елемента
        hash_value = self._hash(item)
        
        # Перші p бітів визначають індекс регістра
        index = hash_value >> (64 - self.p)
        
        # Решта бітів використовуються для підрахунку ведучих нулів
        remaining_bits = hash_value & ((1 << (64 - self.p)) - 1)
        
        # Підраховуємо позицію першої одиниці
        rank = self._count_leading_zeros(remaining_bits, 64 - self.p)
        
        # Зберігаємо максимальне значення для цього регістра
        self.registers[index] = max(self.registers[index], rank)
    
    def count(self) -> int:
        """
        Повертає наближену оцінку кількості унікальних елементів.
        
        Використовує формулу HyperLogLog з корекціями для малих
        та великих значень.
        
        Returns:
            Наближена кількість унікальних елементів
        """
        # Обчислюємо середнє гармонійне 2^(-register)
        harmonic_sum = sum(2.0 ** (-reg) for reg in self.registers)
        
        # Базова оцінка HyperLogLog
        estimate = self.alpha * (self.m ** 2) / harmonic_sum
        
        # Корекція для малих значень (Linear Counting)
        if estimate <= 2.5 * self.m:
            # Підраховуємо кількість порожніх регістрів
            zeros = self.registers.count(0)
            if zeros > 0:
                # Використовуємо Linear Counting для малих значень
                estimate = self.m * math.log(self.m / zeros)
        
        # Корекція для дуже великих значень
        elif estimate > (1 << 32) / 30:
            estimate = -(1 << 32) * math.log(1 - estimate / (1 << 32))
        
        return int(estimate)
    
    def memory_usage(self) -> int:
        """
        Повертає приблизний обсяг пам'яті в байтах.
        
        Returns:
            Обсяг пам'яті в байтах
        """
        # Кожен регістр зберігає число до 64-p, тому достатньо ~6 бітів
        # На практиці Python використовує більше, але теоретично це ~m * 6 / 8 байтів
        return self.m  # В нашій реалізації кожен регістр - це int


def load_ip_addresses(filepath: str) -> Generator[str, None, None]:
    """
    Завантажує IP-адреси з лог-файлу (генератор для економії пам'яті).
    
    Підтримує JSON-формат логів з полем 'remote_addr'.
    Ігнорує некоректні рядки.
    
    Args:
        filepath: Шлях до лог-файлу
        
    Yields:
        IP-адреси з лог-файлу
    """
    with open(filepath, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            
            try:
                # Спроба розпарсити JSON
                log_entry = json.loads(line)
                
                # Витягуємо IP-адресу
                ip_address = log_entry.get('remote_addr', '')
                
                # Перевіряємо валідність IP
                if ip_address and is_valid_ip(ip_address):
                    yield ip_address
                    
            except (json.JSONDecodeError, KeyError, TypeError):
                # Ігноруємо некоректні рядки
                continue


def is_valid_ip(ip: str) -> bool:
    """
    Перевіряє, чи є рядок валідною IPv4 адресою.
    
    Args:
        ip: Рядок для перевірки
        
    Returns:
        True якщо валідна IPv4 адреса
    """
    parts = ip.split('.')
    if len(parts) != 4:
        return False
    
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False


def count_unique_exact(ip_addresses: List[str]) -> Tuple[int, float]:
    """
    Точний підрахунок унікальних IP-адрес за допомогою set.
    
    Args:
        ip_addresses: Список IP-адрес
        
    Returns:
        Кортеж (кількість унікальних, час виконання)
    """
    start_time = time.time()
    
    unique_ips = set(ip_addresses)
    count = len(unique_ips)
    
    elapsed_time = time.time() - start_time
    
    return count, elapsed_time


def count_unique_hyperloglog(ip_addresses: List[str], precision: int = 14) -> Tuple[int, float]:
    """
    Наближений підрахунок унікальних IP-адрес за допомогою HyperLogLog.
    
    Args:
        ip_addresses: Список IP-адрес
        precision: Параметр точності HyperLogLog (4-16)
        
    Returns:
        Кортеж (наближена кількість унікальних, час виконання)
    """
    start_time = time.time()
    
    hll = HyperLogLog(p=precision)
    for ip in ip_addresses:
        hll.add(ip)
    
    count = hll.count()
    elapsed_time = time.time() - start_time
    
    return count, elapsed_time


def compare_methods(filepath: str) -> None:
    """
    Порівнює методи підрахунку унікальних елементів та виводить результати.
    
    Args:
        filepath: Шлях до лог-файлу
    """
    print(f"Завантаження даних з файлу: {filepath}")
    print("-" * 60)
    
    # Завантажуємо всі IP-адреси в список для коректного порівняння
    ip_addresses = list(load_ip_addresses(filepath))
    total_records = len(ip_addresses)
    
    print(f"Загальна кількість записів: {total_records}")
    print("-" * 60)
    
    if total_records == 0:
        print("Помилка: файл не містить валідних IP-адрес")
        return
    
    # Точний підрахунок
    exact_count, exact_time = count_unique_exact(ip_addresses)
    
    # HyperLogLog підрахунок
    hll_count, hll_time = count_unique_hyperloglog(ip_addresses)
    
    # Обчислюємо похибку
    error_percent = abs(hll_count - exact_count) / exact_count * 100 if exact_count > 0 else 0
    
    # Виводимо результати у вигляді таблиці
    print("\nРезультати порівняння:")
    print(f"{'':25} {'Точний підрахунок':>20} {'HyperLogLog':>15}")
    print("-" * 60)
    print(f"{'Унікальні елементи':25} {exact_count:>20.1f} {hll_count:>15.1f}")
    print(f"{'Час виконання (сек.)':25} {exact_time:>20.6f} {hll_time:>15.6f}")
    print("-" * 60)
    print(f"{'Похибка HyperLogLog':25} {error_percent:>35.2f}%")
    
    # Додаткова інформація
    print("\n" + "=" * 60)
    print("Додаткова інформація:")
    print("=" * 60)
    print(f"Параметр точності HyperLogLog (p): 14")
    print(f"Кількість регістрів (m): {2**14}")
    print(f"Теоретична стандартна похибка: {1.04 / (2**7):.2%}")
    print(f"Фактична похибка: {error_percent:.2%}")
    
    # Порівняння пам'яті
    hll_memory = 2**14  # байтів (теоретично)
    set_memory_estimate = exact_count * 50  # приблизно 50 байтів на IP в set
    print(f"\nОрієнтовне використання пам'яті:")
    print(f"  Set: ~{set_memory_estimate / 1024:.2f} KB")
    print(f"  HyperLogLog: ~{hll_memory / 1024:.2f} KB")
    print(f"  Економія: {(1 - hll_memory / set_memory_estimate) * 100:.1f}%")


def generate_test_data(num_records: int, num_unique: int) -> List[str]:
    """
    Генерує тестовий набір IP-адрес для демонстрації.
    
    Args:
        num_records: Загальна кількість записів
        num_unique: Кількість унікальних IP-адрес
        
    Returns:
        Список IP-адрес
    """
    import random
    
    # Генеруємо унікальні IP-адреси
    unique_ips = [
        f"{random.randint(1, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}"
        for _ in range(num_unique)
    ]
    
    # Створюємо набір даних з повторами
    return [random.choice(unique_ips) for _ in range(num_records)]


def demo_with_large_dataset():
    """
    Демонстрація роботи з великим набором даних.
    """
    print("=" * 60)
    print("ДЕМОНСТРАЦІЯ З ВЕЛИКИМ НАБОРОМ ДАНИХ")
    print("=" * 60)
    
    # Параметри тестового набору
    num_records = 100_000
    num_unique = 10_000
    
    print(f"\nГенерація {num_records:,} записів ({num_unique:,} унікальних IP)...")
    ip_addresses = generate_test_data(num_records, num_unique)
    
    print("-" * 60)
    
    # Точний підрахунок
    exact_count, exact_time = count_unique_exact(ip_addresses)
    
    # HyperLogLog підрахунок
    hll_count, hll_time = count_unique_hyperloglog(ip_addresses)
    
    # Обчислюємо похибку
    error_percent = abs(hll_count - exact_count) / exact_count * 100 if exact_count > 0 else 0
    
    # Виводимо результати
    print("\nРезультати порівняння:")
    print(f"{'':25} {'Точний підрахунок':>20} {'HyperLogLog':>15}")
    print("-" * 60)
    print(f"{'Унікальні елементи':25} {exact_count:>20.1f} {hll_count:>15.1f}")
    print(f"{'Час виконання (сек.)':25} {exact_time:>20.4f} {hll_time:>15.4f}")
    print("-" * 60)
    print(f"{'Похибка HyperLogLog':25} {error_percent:>35.2f}%")
    
    # Порівняння пам'яті
    hll_memory = 2**14
    set_memory_estimate = exact_count * 50
    print(f"\nОрієнтовне використання пам'яті:")
    print(f"  Set: ~{set_memory_estimate / 1024:.2f} KB")
    print(f"  HyperLogLog: ~{hll_memory / 1024:.2f} KB")
    if set_memory_estimate > hll_memory:
        print(f"  Економія пам'яті: {(1 - hll_memory / set_memory_estimate) * 100:.1f}%")


if __name__ == "__main__":
    # Шлях до лог-файлу
    log_file = "lms-stage-access.log"
    
    print("=" * 60)
    print("АНАЛІЗ ЛОГ-ФАЙЛУ")
    print("=" * 60)
    
    try:
        compare_methods(log_file)
    except FileNotFoundError:
        print(f"Помилка: файл '{log_file}' не знайдено")
    except Exception as e:
        print(f"Помилка при обробці файлу: {e}")
    
    # Демонстрація з великим набором даних
    print("\n")
    demo_with_large_dataset()