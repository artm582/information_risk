#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Самостоятельная работа №1. Дискреционная модель политики безопасности (DAC).
Вариант 7: 9 субъектов (пользователей), 4 объекта.

Модуль 1 - генератор матрицы доступа.
Модуль 2 - интерактивная сессия пользователя.

Кодирование прав в ячейке матрицы (3 бита, числа 0..7):
    бит 0 (вес 1) - Delegate Rights (делегирование прав)
    бит 1 (вес 2) - Write           (запись)
    бит 2 (вес 4) - Read            (чтение)

Запуск:
    python dac_model.py            - случайная матрица при каждом запуске
    python dac_model.py 7          - матрица с фиксированным seed (воспроизводимо)
"""

import random
import sys

# ----------------------------------------------------------------------------
# Параметры варианта 7
# ----------------------------------------------------------------------------
USERS = [
    "admin",      # системный администратор - полный доступ ко всем объектам
    "matwey",
    "artm",
    "misah",
    "any_run",
    "jell",
    "redhat",
    "german",
    "guest",      # 9-й пользователь (в варианте 7 нужно 9 субъектов)
]
ADMIN = "admin"

OBJECTS = ["Object1", "Object2", "Object3", "Object4"]  # 4 объекта

# Номера битов (n из {1, 2, 3}) в терминологии методички
BIT_DELEGATE = 1   # вес 2^0 = 1
BIT_WRITE = 2      # вес 2^1 = 2
BIT_READ = 3       # вес 2^2 = 4

FULL_ACCESS = 7
NO_ACCESS = 0

# Названия прав, которые пользователь вводит в команде grant
RIGHT_NAMES = {
    "read": BIT_READ,
    "write": BIT_WRITE,
    "delegate": BIT_DELEGATE,
    "grant": BIT_DELEGATE,   # синоним
}


# ----------------------------------------------------------------------------
# Работа с битами
# ----------------------------------------------------------------------------
def has_bit(value, n):
    """Проверка n-го бита (n = 1, 2, 3): целочисленное деление на 2^(n-1)
    и проверка нечётности частного (как в методичке)."""
    return (value // 2 ** (n - 1)) % 2 == 1


def set_bit(value, n):
    """Установить n-й бит в 1 (если он ещё не установлен)."""
    if not has_bit(value, n):
        value += 2 ** (n - 1)
    return value


def describe(value):
    """Человекочитаемое описание прав из числа 0..7."""
    if value == NO_ACCESS:
        return "Deny"
    if value == FULL_ACCESS:
        return "Full Access"
    parts = []
    if has_bit(value, BIT_READ):
        parts.append("Read")
    if has_bit(value, BIT_WRITE):
        parts.append("Write")
    if has_bit(value, BIT_DELEGATE):
        parts.append("Delegate Rights")
    return ", ".join(parts)


# ----------------------------------------------------------------------------
# Модуль 1. Генератор матрицы доступа
# ----------------------------------------------------------------------------
def generate_matrix(users=USERS, objects=OBJECTS, admin=ADMIN):
    """Строит матрицу M x N (M - субъекты, N - объекты).
    Администратор получает 7 (полный доступ) на все объекты,
    остальные - случайные значения от 0 до 7."""
    matrix = {}
    for user in users:
        if user == admin:
            matrix[user] = [FULL_ACCESS] * len(objects)
        else:
            matrix[user] = [random.randint(0, 7) for _ in objects]
    return matrix


def print_matrix(matrix, users=USERS, objects=OBJECTS):
    """Вывод матрицы доступа в виде таблицы (аналог Таблицы 1)."""
    width = 24
    print("Subject / Object".ljust(width) + "".join(o.ljust(width) for o in objects))
    print("-" * (width * (len(objects) + 1)))
    for user in users:
        row = user.ljust(width)
        for v in matrix[user]:
            row += describe(v).ljust(width)
        print(row)


def print_matrix_numeric(matrix, users=USERS, objects=OBJECTS):
    """Вывод матрицы в числовом (битовом) виде."""
    print("Subject".ljust(10) + "".join(o.ljust(10) for o in objects))
    for user in users:
        print(user.ljust(10) + "".join(f"{v} ({v:03b})".ljust(10) for v in matrix[user]))


# ----------------------------------------------------------------------------
# Модуль 2. Интерактивная сессия DAC
# ----------------------------------------------------------------------------
def show_permissions(matrix, user):
    print("Ваши права:")
    for i, obj in enumerate(OBJECTS):
        print(f"  {obj}: {describe(matrix[user][i])}")


def ask_object(prompt):
    """Запрашивает номер объекта; возвращает индекс (0..N-1) или None."""
    answer = input(prompt).strip()
    if not answer.isdigit() or not (1 <= int(answer) <= len(OBJECTS)):
        print(f"Ошибка: номер объекта должен быть от 1 до {len(OBJECTS)}.")
        return None
    return int(answer) - 1


def cmd_access(matrix, user, bit):
    """Команды read / write."""
    idx = ask_object("Над каким объектом выполняется операция? ")
    if idx is None:
        return
    if has_bit(matrix[user][idx], bit):
        print("Операция выполнена успешно.")
    else:
        print("Операция отклонена. У вас нет прав на выполнение этого действия.")


def cmd_grant(matrix, user):
    """Команда grant - делегирование прав другому пользователю."""
    idx = ask_object("Для какого объекта предоставляется право? ")
    if idx is None:
        return

    right = input("Какое право предоставляется? ").strip().lower()
    if right not in RIGHT_NAMES:
        print("Ошибка: неизвестное право. Допустимо: read, write, delegate.")
        return
    bit = RIGHT_NAMES[right]

    target = input("Какому пользователю предоставляется право? ").strip()
    if target not in matrix:
        print("Ошибка: пользователь не найден.")
        return
    if target == user:
        print("Ошибка: нельзя делегировать право самому себе.")
        return

    # Проверки по правилам DAC:
    # 1) у пользователя должно быть право делегирования на этот объект;
    # 2) он может передавать только те права, которыми обладает сам.
    if not has_bit(matrix[user][idx], BIT_DELEGATE):
        print("Операция отклонена. У вас нет права делегирования на этот объект.")
        return
    if not has_bit(matrix[user][idx], bit):
        print("Операция отклонена. Нельзя передать право, которого у вас нет.")
        return

    if has_bit(matrix[target][idx], bit):
        print(f"У пользователя {target} это право уже есть. Матрица не изменилась.")
        return

    matrix[target][idx] = set_bit(matrix[target][idx], bit)
    print("Операция выполнена успешно.")


def show_help(is_admin):
    print("Команды: read, write, grant, help, quit" + (", matrix" if is_admin else ""))


def session(matrix, user):
    """Цикл команд одного пользователя. Завершается по команде quit."""
    print("Идентификация прошла успешно. Добро пожаловать в систему.")
    show_permissions(matrix, user)
    while True:
        print()
        try:
            command = input("Ожидаю ваши команды> ").strip().lower()
        except EOFError:
            command = "quit"
        if command == "read":
            cmd_access(matrix, user, BIT_READ)
        elif command == "write":
            cmd_access(matrix, user, BIT_WRITE)
        elif command == "grant":
            cmd_grant(matrix, user)
        elif command == "help":
            show_help(user == ADMIN)
        elif command == "matrix" and user == ADMIN:
            print_matrix(matrix)
        elif command == "quit":
            print(f"Сессия пользователя {user} завершена. До свидания!")
            print()
            return
        elif command == "":
            continue
        else:
            print("Неизвестная команда. Введите help для списка команд.")


def main():
    if len(sys.argv) > 1:
        random.seed(int(sys.argv[1]))

    matrix = generate_matrix()
    print("Матрица доступа сформирована.\n")
    print_matrix(matrix)
    print()

    while True:
        try:
            user = input("Пользователь: ").strip()
        except EOFError:
            break
        if user in ("exit", "q"):
            break
        if user not in matrix:
            print("Идентификация не пройдена: такой пользователь не найден.")
            print()
            continue
        session(matrix, user)


if __name__ == "__main__":
    main()
