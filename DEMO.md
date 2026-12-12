# Как воспроизвести демо

```bash
pip install -e ".[ed25519]"

# 1. Полный прогон: источники, которые не ответили, видны сразу
attest doctor
attest run example.com

# 2. Прогон с сохранением и пломбой
attest run example.com --save --bundle --sign-alg ed25519

# 3. Независимая проверка (ключ не нужен — публичный ключ в манифесте)
attest verify .attest/bundles/<timestamp>-example.com-run1/

# 4. Ловим подмену: меняем байт и проверяем снова
sed -i 's/104.20.23.154/6.6.6.6/' .attest/bundles/*/report.md
attest verify .attest/bundles/*/    # FAIL, exit 3

# 5. История и diff
attest history example.com
attest diff example.com
```

Ожидаемые результаты:

* на домене `example.com` в типичной сети ответит только `dns` →
  `VERDICT: INCONCLUSIVE`, `COVERAGE: 25%`;
* `attest run example.com -s dns` → `VERDICT: PARTIAL` (100% выбранных, но
  исследование неполное);
* несуществующий домен → `VERDICT: COMPLETE` и «real negative» — NXDOMAIN
  это ответ, а не сбой;
* модификация любого файла бандла → `FAIL`, exit code 3.
