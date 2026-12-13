# Ветки команды после объединения

[PR #9](https://github.com/le000nid/security-agent/pull/9) объединён обычным merge commit `0d7fbe028caea898514f9968dc27c6cfb65525f1`. [CI этого коммита](https://github.com/le000nid/security-agent/actions/runs/49084795501) прошёл на Ubuntu, Windows, macOS и в Docker.

| Исходная ветка | Авторы и исходные коммиты | Что вошло в main | Что осталось в архиве | Проверенная архивная точка |
| --- | --- | --- | --- | --- |
| `D` | Chingizxan (`ee72f50`, `8ac3081`, `a00d40a`, `7f46bf4`), Stepan Gaponov (`a242668`, `2ab1d21`) | Номера, происхождение и ограничения кандидатов в матрице VEGA | 22 кандидата без независимой проверки, отдельные runtime и архивы | [archive/2026-12-13/d](https://github.com/le000nid/security-agent/tree/archive/2026-12-13/d) · `2ab1d21396b81303c390fa033ba82ac61f72b7d4` |
| `feature/sast-jokes`, [PR #7](https://github.com/le000nid/security-agent/pull/7) | Muzzikon (`c55f24c`, `22703d0`, `c7fbc59`) | Исправление чтения Markdown с LF и CRLF, регрессионные тесты, адаптация `a1290b3` | Старые профили расследования, CTF runtime и его CLI | [archive/2026-12-13/sast-jokes](https://github.com/le000nid/security-agent/tree/archive/2026-12-13/sast-jokes) · `c7fbc59572e45e5a9680bc729216be9214037637` |
| `feature/vega-defensive-workshops`, [PR #8](https://github.com/le000nid/security-agent/pull/8) | Stepan Gaponov (`70499a8`) | Защитные практикумы, фикстуры, статическое правило с регрессией и сравнение результатов локального упражнения Blue, адаптация `3e5840c` | Отдельная история и API сравнения сканов | [archive/2026-12-13/vega-defensive-workshops](https://github.com/le000nid/security-agent/tree/archive/2026-12-13/vega-defensive-workshops) · `70499a86e09578868df59f888cc12c08eac583c9` |

Архивные теги сверены с точными удалёнными головами исходных веток. Теги `backup/2026-11-30/*` сохраняют предыдущие точки интеграции. Сводка происхождения и карта заданий находятся в [инвентаризации](TEAM_INVENTORY.md) и [матрице VEGA](../vega/docs/TASK_MATRIX.md).

Удалённые ветки `codex/submission-safe` и `feature/unified-checks-ui` удалены после проверки, что их опубликованные головы входят в историю `main`. Ветка `D` удалена после проверки её архивного тега. Локальная `feature/unified-checks-ui` сохранена на `f32b576` вместе с предыдущим локальным коммитом `0d93316`. Эти два коммита не опубликованы.

PR #7 и #8 остаются открытыми. GitHub вернул интеграции 403 при попытке добавить поясняющие комментарии. Владельцу нужно добавить пояснения по таблице, закрыть оба PR как частично перенесённые и удалить их рабочие ветки после сверки тегов. Обе ветки пока сохранены, чтобы PR можно было закрыть с пояснениями.
