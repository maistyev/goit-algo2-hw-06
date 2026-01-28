import hashlib
from typing import Dict, List, Any


class BloomFilter:
    """
    Реалізація фільтра Блума.
    
    Атрибути:
        size: Розмір бітового масиву
        num_hashes: Кількість хеш-функцій
        bit_array: Бітовий масив для зберігання стану фільтра
    """
    
    def __init__(self, size: int = 1000, num_hashes: int = 3):
        """
        Ініціалізація фільтра Блума.
        
        Args:
            size: Розмір бітового масиву (за замовчуванням 1000)
            num_hashes: Кількість хеш-функцій (за замовчуванням 3)
        """
        self.size = size
        self.num_hashes = num_hashes
        # Використовуємо список булевих значень як бітовий масив
        self.bit_array = [False] * size
    
    def _get_hash_values(self, item: str) -> List[int]:
        """
        Генерує список індексів на основі хеш-функцій.
        
        Використовуємо техніку подвійного хешування:
        hash_i(item) = (hash1(item) + i * hash2(item)) % size
        
        Args:
            item: Елемент для хешування
            
        Returns:
            Список індексів у бітовому масиві
        """
        hash_values = []
        
        # Перетворюємо рядок у байти для хешування
        item_bytes = item.encode('utf-8')
        
        # Отримуємо два базових хеші за допомогою різних алгоритмів
        hash1 = int(hashlib.md5(item_bytes).hexdigest(), 16)
        hash2 = int(hashlib.sha256(item_bytes).hexdigest(), 16)
        
        # Генеруємо потрібну кількість хешів за допомогою подвійного хешування
        for i in range(self.num_hashes):
            combined_hash = (hash1 + i * hash2) % self.size
            hash_values.append(combined_hash)
        
        return hash_values
    
    def add(self, item: Any) -> None:
        """
        Додає елемент до фільтра Блума.
        
        Args:
            item: Елемент для додавання (буде перетворений на рядок)
        """
        # Обробка некоректних значень
        if item is None:
            item = ""
        
        # Перетворюємо на рядок
        item_str = str(item)
        
        # Отримуємо індекси та встановлюємо відповідні біти
        for index in self._get_hash_values(item_str):
            self.bit_array[index] = True
    
    def contains(self, item: Any) -> bool:
        """
        Перевіряє, чи елемент можливо присутній у фільтрі.
        
        Args:
            item: Елемент для перевірки
            
        Returns:
            True — елемент можливо присутній (або хибнопозитивний результат)
            False — елемент точно відсутній
        """
        # Обробка некоректних значень
        if item is None:
            item = ""
        
        # Перетворюємо на рядок
        item_str = str(item)
        
        # Перевіряємо всі біти за відповідними індексами
        for index in self._get_hash_values(item_str):
            if not self.bit_array[index]:
                return False
        
        return True
    
    def __contains__(self, item: Any) -> bool:
        """
        Підтримка оператора 'in'.
        
        Приклад: if "password" in bloom_filter: ...
        """
        return self.contains(item)


def check_password_uniqueness(bloom_filter: BloomFilter, passwords: List[Any]) -> Dict[str, str]:
    """
    Перевіряє список паролів на унікальність за допомогою фільтра Блума.
    
    Args:
        bloom_filter: Екземпляр BloomFilter з існуючими паролями
        passwords: Список паролів для перевірки
        
    Returns:
        Словник з результатами перевірки для кожного пароля
        Ключ — пароль, значення — статус ("вже використаний" або "унікальний")
    """
    results = {}
    
    for password in passwords:
        # Обробка некоректних значень
        if password is None:
            password_str = ""
        else:
            password_str = str(password)
        
        # Перевіряємо наявність пароля у фільтрі
        if bloom_filter.contains(password_str):
            results[password_str] = "вже використаний"
        else:
            results[password_str] = "унікальний"
    
    return results


if __name__ == "__main__":
    # Ініціалізація фільтра Блума
    bloom = BloomFilter(size=1000, num_hashes=3)

    # Додавання існуючих паролів
    existing_passwords = ["password123", "admin123", "qwerty123"]
    for password in existing_passwords:
        bloom.add(password)

    # Перевірка нових паролів
    new_passwords_to_check = ["password123", "newpassword", "admin123", "guest"]
    results = check_password_uniqueness(bloom, new_passwords_to_check)

    # Виведення результатів
    for password, status in results.items():
        print(f"Пароль '{password}' — {status}.")
    
    print("\n" + "=" * 50)
    print("Додаткові тести:")
    print("=" * 50)
    
    # Тест з порожніми та некоректними значеннями
    bloom2 = BloomFilter(size=500, num_hashes=4)
    bloom2.add("")
    bloom2.add(None)
    bloom2.add(12345)
    
    test_passwords = ["", None, 12345, "новий_пароль", "test"]
    results2 = check_password_uniqueness(bloom2, test_passwords)
    
    for password, status in results2.items():
        print(f"Пароль '{password}' — {status}.")
    
    # Демонстрація оператора 'in'
    print("\n" + "=" * 50)
    print("Демонстрація оператора 'in':")
    print("=" * 50)
    print(f"'password123' in bloom: {'password123' in bloom}")
    print(f"'unknown' in bloom: {'unknown' in bloom}")