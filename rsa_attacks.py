import math
import random
import time
from math import gcd
from typing import Tuple, Optional, List, Dict, Any
from datetime import datetime


try:
    import matplotlib.pyplot as plt
    import numpy as np

    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False
    plt = None
    np = None
    print("Matplotlib не установлен. Графики будут отключены.")


class RSACryptanalysis:

    def __init__(self):
        self.performance_data = []
        self.attack_history = []
        self.prime_cache = {}
        self.setup_logging()

    def setup_logging(self):

        self.log_file = f"rsa_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        self._log("=" * 70)
        self._log("ИНИЦИАЛИЗАЦИЯ СИСТЕМЫ КРИПТОАНАЛИЗА RSA")
        self._log("=" * 70)

    def _log(self, message: str):

        timestamp = datetime.now().strftime("%H:%M:%S")
        log_message = f"[{timestamp}] {message}"
        print(log_message)
        with open(self.log_file, 'a', encoding='utf-8') as f:
            f.write(log_message + '\n')

    def is_prime(self, n: int, k: int = 20) -> bool:
        if n in self.prime_cache:
            return self.prime_cache[n]

        if n < 2:
            return False
        if n in (2, 3):
            return True
        if n % 2 == 0:
            return False

        r, d = 0, n - 1
        while d % 2 == 0:
            r += 1
            d //= 2

        for _ in range(k):
            a = random.randint(2, n - 2)
            x = pow(a, d, n)

            if x == 1 or x == n - 1:
                continue

            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                self.prime_cache[n] = False
                return False

        self.prime_cache[n] = True
        return True

    def generate_strong_prime(self, bit_length: int = 32) -> int:

        self._log(f"Генерация {bit_length}-битного простого числа...")

        attempts = 0
        while attempts < 1000:
            candidate = random.getrandbits(bit_length)
            candidate |= (1 << (bit_length - 1)) | 1

            if self.is_prime(candidate):
                self._log(f"Сгенерировано простое число: {candidate}")
                return candidate

            attempts += 1

        raise ValueError(f"Не удалось сгенерировать простое число за {attempts} попыток")

    def mod_inverse(self, a: int, m: int) -> Optional[int]:

        def extended_gcd(a_val: int, b_val: int) -> Tuple[int, int, int]:
            if a_val == 0:
                return b_val, 0, 1
            gcd_val, x1, y1 = extended_gcd(b_val % a_val, a_val)
            x = y1 - (b_val // a_val) * x1
            y = x1
            return gcd_val, x, y

        gcd_val, x, _ = extended_gcd(a % m, m)
        if gcd_val != 1:
            return None
        return (x % m + m) % m

    def generate_rsa_keys(self, bit_length: int = 64) -> Tuple[Tuple[int, int], Tuple[int, int], int, int, int]:

        self._log(f"ГЕНЕРАЦИЯ RSA КЛЮЧЕЙ ({bit_length} бит)")

        p = self.generate_strong_prime(bit_length // 2)
        q = self.generate_strong_prime(bit_length // 2)

        while q == p:
            q = self.generate_strong_prime(bit_length // 2)

        n = p * q
        phi = (p - 1) * (q - 1)

        for e in [65537, 17, 3]:
            if 1 < e < phi and gcd(e, phi) == 1:
                d = self.mod_inverse(e, phi)
                if d:
                    self._log(f"Ключи сгенерированы: n={n}, e={e}")
                    return (n, e), (n, d), p, q, phi

        e = random.randint(3, min(phi - 1, 2 ** 16))
        while gcd(e, phi) != 1:
            e = random.randint(3, min(phi - 1, 2 ** 16))

        d = self.mod_inverse(e, phi)
        return (n, e), (n, d), p, q, phi

    def generate_wiener_vulnerable_keys(self, bit_length: int = 64) -> Tuple[
        Tuple[int, int], Tuple[int, int], int, int, int]:

        self._log("Генерация уязвимых для атаки Винера ключей...")

        p = self.generate_strong_prime(bit_length // 2)
        q = self.generate_strong_prime(bit_length // 2)
        while q == p:
            q = self.generate_strong_prime(bit_length // 2)

        n = p * q
        phi = (p - 1) * (q - 1)

        max_d = max(3, int((n ** 0.25) / 3))
        d = random.randint(3, max_d)

        while gcd(d, phi) != 1:
            d = random.randint(3, max_d)

        e = self.mod_inverse(d, phi)
        if e is None:
            return self.generate_wiener_vulnerable_keys(bit_length)

        self._log(f"Уязвимые ключи сгенерированы: d={d} (малое)")
        return (n, e), (n, d), p, q, phi

    def generate_close_primes_keys(self, bit_length: int = 64) -> Tuple[
        Tuple[int, int], Tuple[int, int], int, int, int]:

        self._log("Генерация ключей с близкими простыми числами...")

        base = self.generate_strong_prime(bit_length // 2)
        p = base

        for offset in range(2, 1000, 2):
            q_candidate = base + offset
            if self.is_prime(q_candidate):
                q = q_candidate
                break
        else:
            q = self.generate_strong_prime(bit_length // 2)

        n = p * q
        phi = (p - 1) * (q - 1)

        e = 65537
        while gcd(e, phi) != 1:
            e = random.randint(3, phi - 1)

        d = self.mod_inverse(e, phi)
        return (n, e), (n, d), p, q, phi

    def generate_small_factor_keys(self, bit_length: int = 64) -> Tuple[
        Tuple[int, int], Tuple[int, int], int, int, int]:
        self._log("Генерация ключей с малым множителем...")
        p = self.generate_strong_prime(16)
        q = self.generate_strong_prime(bit_length)
        n = p * q
        phi = (p - 1) * (q - 1)
        e = 65537
        while gcd(e, phi) != 1:
            e = random.randint(3, phi - 1)
        d = self.mod_inverse(e, phi)
        return (n, e), (n, d), p, q, phi


    def trial_division_attack(self, n: int, max_trials: int = 1000000) -> Tuple[Optional[int], Optional[int], float]:
        self._log(f"ЗАПУСК АТАКИ ПРОБНЫМ ДЕЛЕНИЕМ на n={n}")
        start_time = time.perf_counter()
        if n % 2 == 0:
            return 2, n // 2, time.perf_counter() - start_time
        small_primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]
        for prime in small_primes:
            if n % prime == 0:
                return prime, n // prime, time.perf_counter() - start_time
        divisor = 3
        trials = 0
        sqrt_n = math.isqrt(n)
        while divisor <= sqrt_n and trials < max_trials:
            if trials % 100000 == 0 and trials > 0:
                self._log(f"   ... проверено {trials} делителей")
            if n % divisor == 0:
                execution_time = time.perf_counter() - start_time
                self._log(f"НАЙДЕН ДЕЛИТЕЛЬ: {divisor} (за {trials} попыток)")
                return divisor, n // divisor, execution_time
            divisor += 2
            trials += 1
        execution_time = time.perf_counter() - start_time
        self._log(f"Делитель не найден за {trials} попыток")
        return None, None, execution_time



    def pollard_rho_attack(self, n: int, max_iterations: int = 1000000) -> Tuple[Optional[int], Optional[int], float]:
        self._log(f"ЗАПУСК ρ-АТАКИ ПОЛЛАРДА на n={n}")
        start_time = time.perf_counter()
        if n % 2 == 0:
            return 2, n // 2, time.perf_counter() - start_time
        def f(x: int, c: int) -> int:
            return (x * x + c) % n
        for c in [1, 2, 3, 4, 5]:
            x = random.randint(2, n - 1)
            y = x
            d = 1
            iteration = 0
            self._log(f"   Попытка с c={c}")
            while d == 1 and iteration < max_iterations:
                x = f(x, c)
                y = f(f(y, c), c)
                d = gcd(abs(x - y), n)
                iteration += 1
                if d != 1 and d != n:
                    execution_time = time.perf_counter() - start_time
                    self._log(f"НАЙДЕН ДЕЛИТЕЛЬ: {d} (c={c}, итераций: {iteration})")
                    return d, n // d, execution_time
        execution_time = time.perf_counter() - start_time
        self._log(f"Атака не удалась")
        return None, None, execution_time

    def continued_fraction(self, a: int, b: int) -> List[int]:
        cf = []
        while b != 0:
            cf.append(a // b)
            a, b = b, a % b
        return cf

    def get_convergents(self, cf: List[int], max_count: int) -> List[Tuple[int, int]]:
        if not cf:
            return []
        convergents = []
        h0, h1 = 0, 1
        k0, k1 = 1, 0
        for i, a in enumerate(cf):
            if i >= max_count:
                break
            h = a * h1 + h0
            k = a * k1 + k0
            convergents.append((h, k))
            h0, h1 = h1, h
            k0, k1 = k1, k
        return convergents

    def wiener_attack(self, e: int, n: int, max_convergents: int = 100) -> Tuple[
        Optional[int], Optional[int], Optional[int], float]:
        self._log(f"ЗАПУСК АТАКИ ВИНЕРА: e={e}, n={n}")
        start_time = time.perf_counter()
        cf = self.continued_fraction(e, n)
        convergents = self.get_convergents(cf, max_convergents)
        self._log(f"Анализ {len(convergents)} подходящих дробей...")
        for i, (k, d) in enumerate(convergents):
            if k == 0 or d == 0:
                continue
            if (e * d) % k == 1:
                phi = (e * d - 1) // k
                b = n - phi + 1
                discriminant = b * b - 4 * n
                if discriminant >= 0:
                    root = math.isqrt(discriminant)
                    if root * root == discriminant:
                        p = (b + root) // 2
                        q = (b - root) // 2
                        if p * q == n and p > 0 and q > 0:
                            execution_time = time.perf_counter() - start_time
                            self._log(f"АТАКА УСПЕШНА! d={d}, p={p}, q={q}")
                            return d, p, q, execution_time
        execution_time = time.perf_counter() - start_time
        self._log("Атака Винера не удалась")
        return None, None, None, execution_time

    def demonstrate_rsa_workflow(self) -> Dict[str, Any]:

        self._log("\n" + "=" * 70)
        self._log("ДЕМОНСТРАЦИЯ RSA ШИФРОВАНИЯ")
        self._log("=" * 70)

        public_key, private_key, p, q, phi = self.generate_rsa_keys(64)
        n, e = public_key
        n_priv, d = private_key

        if (e * d) % phi != 1:
            self._log("ОШИБКА: Некорректные ключи!")
            raise ValueError("Invalid RSA keys")

        messages = [42, 12345, 65537, 999999]
        encryption_results = []

        for msg in messages:
            ciphertext = pow(msg, e, n)
            decrypted = pow(ciphertext, d, n)
            success = msg == decrypted
            encryption_results.append({
                'message': msg,
                'ciphertext': ciphertext,
                'decrypted': decrypted,
                'success': success
            })

        return {
            'public_key': public_key,
            'private_key': private_key,
            'primes': (p, q),
            'phi': phi,
            'encryption_test': encryption_results,
            'key_size': n.bit_length()
        }

    def run_comprehensive_attacks(self):

        self._log("\n" + "=" * 70)
        self._log("КОМПЛЕКСНЫЙ КРИПТОАНАЛИЗ RSA")
        self._log("=" * 70)

        attacks_results = []

        self._log("\nАТАКА 1/4: ПРОБНОЕ ДЕЛЕНИЕ")
        small_factor_pub, _, p_small, q_small, _ = self.generate_small_factor_keys(64)
        n_small, e_small = small_factor_pub

        self._log(f"Тестирование на ключах с малым множителем: p={p_small}")
        p1, q1, t1 = self.trial_division_attack(n_small)
        success1 = p1 is not None and p1 * q1 == n_small
        attacks_results.append(("Пробное деление", p1, q1, t1, success1, n_small))

        self._log("\nАТАКА 2/4: МЕТОД ФЕРМА")
        close_primes_pub, _, p_close, q_close, _ = self.generate_close_primes_keys(64)
        n_close, e_close = close_primes_pub

        self._log(f"Тестирование на близких простых: |p-q|={abs(p_close - q_close)}")
        p2, q2, t2 = self.fermat_attack(n_close)
        success2 = p2 is not None and p2 * q2 == n_close
        attacks_results.append(("Метод Ферма", p2, q2, t2, success2, n_close))

        self._log("\nАТАКА 3/4: ρ-МЕТОД ПОЛЛАРДА")
        standard_pub, _, p_std, q_std, _ = self.generate_rsa_keys(48)
        n_std, e_std = standard_pub

        self._log(f"Тестирование на стандартных ключах")
        p3, q3, t3 = self.pollard_rho_attack(n_std)
        success3 = p3 is not None and p3 * q3 == n_std
        attacks_results.append(("ρ-метод Полларда", p3, q3, t3, success3, n_std))

        self._log("\nАТАКА 4/4: АТАКА ВИНЕРА")
        wiener_pub, wiener_priv, p_w, q_w, phi_w = self.generate_wiener_vulnerable_keys(64)
        n_w, e_w = wiener_pub
        n_priv_w, d_actual = wiener_priv

        self._log(f"Тестирование на уязвимых ключах: d={d_actual}")
        d_found, p_found, q_found, t4 = self.wiener_attack(e_w, n_w)
        success4 = d_found == d_actual
        attacks_results.append(("Атака Винера", p_found, q_found, t4, success4, n_w))

        self._print_detailed_results(attacks_results)

        if HAS_MATPLOTLIB:
            self._create_performance_chart(attacks_results)

    def _print_detailed_results(self, attacks_results: List[tuple]):

        self._log("\n" + "=" * 80)
        self._log("ДЕТАЛЬНЫЕ РЕЗУЛЬТАТЫ АТАК")
        self._log("=" * 80)

        self._log(f"{'Метод':<20} {'Время (сек)':<12} {'Статус':<10} {'Найденные множители'}")
        self._log("-" * 80)

        for attack_result in attacks_results:
            name, p_found, q_found, time_taken, success, n_val = attack_result
            if p_found and q_found:
                if name == "Атака Винера":
                    status = "УСПЕХ" if success else "ОШИБКА"
                    factors = f"d={p_found if not success else 'найдено'}, p={p_found}, q={q_found}"
                else:
                    status = "УСПЕХ" if success else "ОШИБКА"
                    factors = f"{p_found} × {q_found} = {p_found * q_found}"
            else:
                status = "НЕУДАЧА"
                factors = "Не найдены"

            self._log(f"{name:<20} {time_taken:<12.6f} {status:<10} {factors}")


        successful_attacks = sum(1 for result in attacks_results if result[4])
        total_attacks = len(attacks_results)

        self._log("\n" + "=" * 80)
        self._log("СТАТИСТИКА ЭФФЕКТИВНОСТИ")
        self._log("=" * 80)
        self._log(
            f"Успешных атак: {successful_attacks} из {total_attacks} ({successful_attacks / total_attacks * 100:.1f}%)")


        successful_times = [(result[0], result[3]) for result in attacks_results if result[4]]
        if successful_times:
            fastest = min(successful_times, key=lambda x: x[1])
            slowest = max(successful_times, key=lambda x: x[1])
            self._log(f"Самый быстрый метод: {fastest[0]} ({fastest[1]:.6f} сек)")
            self._log(f"Самый медленный метод: {slowest[0]} ({slowest[1]:.6f} сек)")

    def _create_performance_chart(self, attacks_results: List[tuple]):

        try:

            if plt is None or np is None:
                self._log("Matplotlib не доступен. Графики не будут созданы.")
                return

            fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 6))

            methods = [result[0] for result in attacks_results]
            times = [result[3] for result in attacks_results]
            success = [result[4] for result in attacks_results]
            colors = ['green' if s else 'red' for s in success]


            bars = ax1.bar(methods, times, color=colors, alpha=0.7)
            ax1.set_title('Время выполнения атак', fontsize=14, fontweight='bold')
            ax1.set_ylabel('Время (секунды)', fontsize=12)
            ax1.tick_params(axis='x', rotation=45)

            for bar, time_val in zip(bars, times):
                height = bar.get_height()
                ax1.text(bar.get_x() + bar.get_width() / 2., height,
                         f'{time_val:.4f}s', ha='center', va='bottom')


            success_rate = [1 if s else 0 for s in success]
            ax2.bar(methods, success_rate, color=colors, alpha=0.7)
            ax2.set_title('Успешность атак', fontsize=14, fontweight='bold')
            ax2.set_ylabel('Успех', fontsize=12)
            ax2.set_ylim(0, 1.2)
            ax2.tick_params(axis='x', rotation=45)

            for i, (method, succ) in enumerate(zip(methods, success)):
                ax2.text(i, 0.5, 'УСПЕХ' if succ else 'НЕУДАЧА',
                         ha='center', va='center', fontweight='bold', fontsize=10)

            plt.tight_layout()
            plt.savefig('rsa_attacks_performance.png', dpi=300, bbox_inches='tight')
            self._log("Графики сохранены в 'rsa_attacks_performance.png'")
            plt.close()

        except Exception as e:
            self._log(f"Ошибка при создании графиков: {e}")

    def run_complete_analysis(self):

        try:
            self._log("ЗАПУСК ПОЛНОГО АНАЛИЗА RSA КРИПТОАНАЛИЗА")

            self.demonstrate_rsa_workflow()

            self.run_comprehensive_attacks()

            self._log("\n" + "=" * 70)
            self._log("АНАЛИЗ УСПЕШНО ЗАВЕРШЕН!")
            self._log("=" * 70)
            self._log("Созданные файлы:")
            self._log("   - Лог выполнения: " + self.log_file)
            if HAS_MATPLOTLIB:
                self._log("   - Графики производительности: rsa_attacks_performance.png")

        except Exception as e:
            self._log(f"Критическая ошибка: {e}")
            import traceback
            traceback.print_exc()


def main():

    print("RSA CRYPTANALYSIS FRAMEWORK")
    print("=" * 50)

    analyzer = RSACryptanalysis()
    analyzer.run_complete_analysis()

if __name__ == "__main__":
    analyzer = RSACryptanalysis()
    print("Демонстрация взлома RSA ключей:")
    analyzer.run_complete_analysis()